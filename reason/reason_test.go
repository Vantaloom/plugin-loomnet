package reason

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestReasonSurvivesText(t *testing.T) {
	e := New(PortInUse, "TCP 443：[nginx]").With("port", "443").With("owner", "nginx] x")
	got := Parse(e.Error())
	if got == nil || got.Code != e.Code || got.Detail != e.Detail || got.Params.Get("owner") != "nginx] x" || got.Params.Get("port") != "443" {
		t.Fatalf("%s became %+v", e, got)
	}
	for _, other := range []string{"", "plain", "[lan] text", "[] x", "[unknown-code] x"} {
		if Parse(other) != nil {
			t.Errorf("%q has no code", other)
		}
	}
}

func TestTheFirstReasonStays(t *testing.T) {
	inner := New(ProxyAuth, "HTTP 407")
	if err := Or(PublicPortClosed, fmt.Errorf("dial: %w", inner)); Of(err) != ProxyAuth {
		t.Fatal(err)
	}
	if err := Or(PublicPortClosed, errors.New("refused")); Of(err) != PublicPortClosed || Plain(err) != "对方的入口没有回应" {
		t.Fatal(err)
	}
}

// Hub 按编号跳到教程的小节，README 里的表就是双方的约定。
func TestReadmeListsEveryCode(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range Codes() {
		if !strings.Contains(string(readme), "| `"+string(code)+"` |") {
			t.Errorf("README does not list %s", code)
		}
	}
	for code, text := range otherSide {
		if !strings.Contains(string(readme), "| `"+string(code)+"?side=other` | "+text+" |") {
			t.Errorf("README does not show %s seen from the other side", code)
		}
	}
}
