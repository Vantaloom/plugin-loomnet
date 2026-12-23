package delivery

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
)

func through(t *testing.T, next RoundTrip) (*http.Response, error) {
	t.Helper()
	w := httptest.NewRecorder()
	resp, err := Report(w, next)(t.Context(), "peer", 0, httptest.NewRequest("POST", "/x", nil))
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.WriteString(`{"code":"unavailable","message":"` + err.Error() + `"}`)
		return FromPlugin(w.Result())
	}
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	return FromPlugin(w.Result())
}

func TestTheResultSurvivesThePlugin(t *testing.T) {
	fail := func(err error) RoundTrip {
		return func(context.Context, string, commonv1.QosTier, *http.Request) (*http.Response, error) {
			return nil, err
		}
	}
	if _, err := through(t, fail(NotSent(errors.New("没有线路")))); !IsNotSent(err) || err.Error() != "没有线路" {
		t.Fatalf("not sent became %v", err)
	}
	if _, err := through(t, fail(errors.New("断了"))); err == nil || IsNotSent(err) {
		t.Fatalf("a request that may have run became %v", err)
	}
	// 对方机器自己说 503、还冒充「没送到」：照样是它的答复。
	resp, err := through(t, func(context.Context, string, commonv1.QosTier, *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Header: http.Header{Header: {notSent}}, Body: io.NopCloser(strings.NewReader("busy"))}, nil
	})
	if err != nil || resp.StatusCode != 503 {
		t.Fatalf("the peer's own 503 became %v %v", resp, err)
	}
}

func TestKernelRefusalIsNotSent(t *testing.T) {
	for status, want := range map[int]bool{http.StatusServiceUnavailable: true, http.StatusBadGateway: false} {
		_, err := FromPlugin(&http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))})
		if err == nil || IsNotSent(err) != want {
			t.Errorf("HTTP %d: %v", status, err)
		}
	}
}

func TestBodyStartsOverForEachRoute(t *testing.T) {
	body := NewBody(io.NopCloser(strings.NewReader("hello world")))
	first := body.Open()
	_, _ = io.ReadFull(first, make([]byte, 5))
	_ = first.Close()
	got, err := io.ReadAll(body.Open())
	if err != nil || string(got) != "hello world" || !body.Replayable() {
		t.Fatalf("%q %v", got, err)
	}

	large := NewBody(io.NopCloser(bytes.NewReader(make([]byte, keepLimit+1))))
	if n, err := io.Copy(io.Discard, large.Open()); err != nil || n != keepLimit+1 || large.Replayable() {
		t.Fatalf("large body: %d %v", n, err)
	}
}

// 上一条线路的读取还卡在来源上，这时换线不能被它拖住，它后来读到的内容也不能丢。
func TestAStuckReadBelongsToTheNextRoute(t *testing.T) {
	src, in := io.Pipe()
	body := NewBody(src)
	first := body.Open()
	go func() { _, _ = in.Write([]byte("one ")) }()
	_, _ = io.ReadFull(first, make([]byte, 4))
	go func() { _, _ = first.Read(make([]byte, 16)) }()
	time.Sleep(20 * time.Millisecond)
	_ = first.Close()

	if !body.Replayable() {
		t.Fatal("not replayable")
	}
	got := make(chan string, 1)
	go func() { all, _ := io.ReadAll(body.Open()); got <- string(all) }()
	_, _ = in.Write([]byte("two"))
	_ = in.Close()
	select {
	case s := <-got:
		if s != "one two" {
			t.Fatalf("%q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stuck")
	}
}
