// Package reason 是连不上的原因编号。编号跟着文字一路传到界面和 Hub，Hub 按它跳到教程里对应的小节，
// 所以定下来就不能改名，也不能换意思，只能新增。每个编号的含义见 README 的「原因编号」。
package reason

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

type Code string

const (
	SignedOut        Code = "signed-out"
	HubUnreachable   Code = "hub-unreachable"
	AuthPending      Code = "auth-pending"
	AuthDenied       Code = "auth-denied"
	SourceOffline    Code = "source-offline"
	TargetOffline    Code = "target-offline"
	RelayUnavailable Code = "relay-unavailable"
	RelayHandshake   Code = "relay-handshake"
	DirectFailed     Code = "direct-failed"
	UDPBlocked       Code = "udp-blocked"
	SymmetricNAT     Code = "symmetric-nat"
	PublicPortClosed Code = "public-port-closed"
	EntryBlocked     Code = "entry-blocked"
	PortInUse        Code = "port-in-use"
	PortDenied       Code = "port-denied"
	NICOffline       Code = "nic-offline"
	KeyMismatch      Code = "key-mismatch"
	ProxyUnavailable Code = "proxy-unavailable"
	ProxyAuth        Code = "proxy-auth"
	ProxyRefused     Code = "proxy-refused"
)

// 不认得编号的旧界面和日志直接显示这些字。
var texts = map[Code]string{
	SignedOut:        "还没有登录 Hub",
	HubUnreachable:   "连不上 Hub",
	AuthPending:      "等待对方批准",
	AuthDenied:       "对方没有同意",
	SourceOffline:    "发起连接的电脑不在线",
	TargetOffline:    "对方的电脑不在线",
	RelayUnavailable: "指定的中转电脑现在用不了",
	RelayHandshake:   "到了中转电脑，但没能接通对方",
	DirectFailed:     "直接连接没有成功",
	UDPBlocked:       "这个网络挡住了直接打洞",
	SymmetricNAT:     "两边的网络都不支持直接打洞",
	PublicPortClosed: "对方的入口没有回应",
	EntryBlocked:     "连到了对方的入口，但加密连接被中断",
	PortInUse:        "入口的端口被别的程序占用",
	PortDenied:       "系统不让普通程序使用这个端口",
	NICOffline:       "选定的网卡没有连上网",
	KeyMismatch:      "对方的身份和登记的不一致",
	ProxyUnavailable: "你设置的代理连不上",
	ProxyAuth:        "代理的账号或密码不对",
	ProxyRefused:     "代理不允许这个连接",
}

// 参数 side=other：问题出在对方那一边，由对方报过来。
var otherSide = map[Code]string{
	UDPBlocked:       "对方的网络挡住了直接打洞",
	PublicPortClosed: "外面的电脑连不到这台电脑的入口",
	EntryBlocked:     "对方连到了入口，但加密连接被中断",
	ProxyUnavailable: "对方设置的代理连不上",
	ProxyAuth:        "对方代理的账号或密码不对",
	ProxyRefused:     "对方的代理不允许这个连接",
}

// Codes 列出全部编号，测试拿它核对 README 和界面文案。
func Codes() []Code {
	all := make([]Code, 0, len(texts))
	for code := range texts {
		all = append(all, code)
	}
	return all
}

func Text(code Code) string { return texts[code] }

// Error 写成「[编号?参数] 说明：技术细节」。proto 里的原因都是一个字符串字段，编号就放在最前面。
type Error struct {
	Code   Code
	Params url.Values // 界面拼文案用，例如占用端口的程序名
	Detail string     // 只给会看的人，不能带令牌和密码
	cause  error
}

func New(code Code, detail string) *Error { return &Error{Code: code, Detail: detail} }

func Wrap(code Code, err error) *Error {
	return &Error{Code: code, Detail: err.Error(), cause: err}
}

func (e *Error) With(key, value string) *Error {
	if e.Params == nil {
		e.Params = url.Values{}
	}
	e.Params.Set(key, value)
	return e
}

// FromOther 把对方报来的原因换到本机的角度来说。
func (e *Error) FromOther() *Error {
	if e.Params.Get("side") == "other" {
		return e.With("side", "this")
	}
	return e.With("side", "other")
}

func (e *Error) text() string {
	if e.Code == DirectFailed {
		switch e.Params.Get("stage") {
		case "probe":
			return "已交换地址，未收到有效对端探测包。请检查两端 UDP 或改用可达的公网入口"
		case "handshake":
			return "已收到有效对端探测包，QUIC 握手超时。请检查两端网络是否限制 QUIC"
		}
	}
	if other := otherSide[e.Code]; other != "" && e.Params.Get("side") == "other" {
		return other
	}
	return texts[e.Code]
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("[" + string(e.Code))
	if len(e.Params) > 0 {
		b.WriteString("?" + e.Params.Encode())
	}
	b.WriteString("] " + e.text())
	if e.Detail != "" {
		b.WriteString("：" + e.Detail)
	}
	return b.String()
}

func (e *Error) Unwrap() error { return e.cause }

// Of 取出错误里的编号，没有编号的返回空。
func Of(err error) Code {
	var coded *Error
	if errors.As(err, &coded) {
		return coded.Code
	}
	return ""
}

// Plain 是给别的插件看的说法，不带编号：它们的界面不认得编号。
func Plain(err error) string {
	var coded *Error
	if !errors.As(err, &coded) {
		coded = Parse(err.Error())
	}
	if coded == nil {
		return err.Error()
	}
	return coded.text()
}

// Or 保留已有的编号，没有时按 code 编号。
func Or(code Code, err error) error {
	if err == nil || Of(err) != "" {
		return err
	}
	return Wrap(code, err)
}

var wire = regexp.MustCompile(`^\[([a-z][a-z-]*)(?:\?([^\]]*))?\] (.*)$`)

// Parse 认出别的进程传过来的原因。不是这种写法的返回 nil。
func Parse(s string) *Error {
	first, _, _ := strings.Cut(s, "\n")
	m := wire.FindStringSubmatch(first)
	if m == nil || texts[Code(m[1])] == "" {
		return nil
	}
	e := &Error{Code: Code(m[1])}
	if m[2] != "" {
		e.Params, _ = url.ParseQuery(m[2])
	}
	_, e.Detail, _ = strings.Cut(m[3], "：")
	return e
}

// FromText 把别的进程的报错还原成带编号的错误，没有编号的按 code 编号。
func FromText(code Code, s string) *Error {
	if e := Parse(s); e != nil {
		return e
	}
	return New(code, s)
}
