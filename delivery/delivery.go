// Package delivery 分清一次跨机请求失败时，对方有没有可能已经执行。没有送出的可以换一条线路重来；
// 送出去过的写操作不能重放，否则会执行两次。
package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"

	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
)

// Header 由线路插件写在回应上，协调器据此决定能不能换线。对方机器回应里的同名字段一律去掉，不能由它说了算。
const Header = "X-Vantaloom-Loomnet-Delivery"

const (
	answered = "answered"
	notSent  = "not-sent"
	unknown  = "unknown"
)

type notSentError struct{ error }

func (e notSentError) Unwrap() error { return e.error }

// NotSent 标记请求还没有写给对方。
func NotSent(err error) error {
	if err == nil {
		return nil
	}
	return notSentError{err}
}

func IsNotSent(err error) bool {
	var e notSentError
	return errors.As(err, &e)
}

type RoundTrip func(ctx context.Context, peerID string, qos commonv1.QosTier, req *http.Request) (*http.Response, error)

// Report 让线路插件把每次请求的结果写进 Header。
func Report(w http.ResponseWriter, next RoundTrip) RoundTrip {
	return func(ctx context.Context, peerID string, qos commonv1.QosTier, req *http.Request) (*http.Response, error) {
		resp, err := next(ctx, peerID, qos, req)
		switch {
		case err == nil:
			resp.Header.Del(Header)
			w.Header().Set(Header, answered)
		case IsNotSent(err):
			w.Header().Set(Header, notSent)
		default:
			w.Header().Set(Header, unknown)
		}
		return resp, err
	}
}

// FromPlugin 读线路插件的回应：对方答复了的原样交回，线路自己的失败变成错误。
func FromPlugin(resp *http.Response) (*http.Response, error) {
	state := resp.Header.Get(Header)
	resp.Header.Del(Header)
	if state == answered {
		return resp, nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	var body struct{ Message string }
	if json.Unmarshal(raw, &body) != nil || body.Message == "" {
		body.Message = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	err := errors.New(body.Message)
	// 没有这个字段的回应是内核自己给的。503 表示插件停用或被拦下，请求没有交出去。
	if state == notSent || state == "" && resp.StatusCode == http.StatusServiceUnavailable {
		return nil, NotSent(err)
	}
	return nil, err
}

// keepLimit 以内的请求内容留一份，换线时重发。更大的只有在还没读过时才能换线。
const keepLimit = 1 << 20

// Body 让同一份请求内容可以依次交给几条线路。
type Body struct {
	src     io.ReadCloser
	reading sync.Mutex // 一次只有一个 src.Read。上一条线路的读取可能还卡在里面，读到的也归下一条线路
	over    atomic.Bool

	mu   sync.Mutex
	kept []byte
	err  error // src 读完或读坏
}

func NewBody(src io.ReadCloser) *Body { return &Body{src: src} }

// Replayable 表示下一条线路还能从头读到完整内容。
func (b *Body) Replayable() bool { return !b.over.Load() }

// Done 在对方答复之后调用，不再保留内容。
func (b *Body) Done() { b.over.Store(true) }

// Open 给一条线路一个从头开始的读取端。关掉它不会关掉原来的内容。
func (b *Body) Open() io.ReadCloser { return &bodyReader{body: b} }

type bodyReader struct {
	body   *Body
	at     int
	closed atomic.Bool
}

// 已经留下来的内容。没有时 ready 为 false，要从 src 读。
func (r *bodyReader) replay(p []byte) (n int, err error, ready bool) {
	b := r.body
	b.mu.Lock()
	defer b.mu.Unlock()
	if r.at < len(b.kept) {
		n = copy(p, b.kept[r.at:])
		r.at += n
		return n, nil, true
	}
	return 0, b.err, b.err != nil
}

func (r *bodyReader) Read(p []byte) (int, error) {
	if r.closed.Load() {
		return 0, http.ErrBodyReadAfterClose
	}
	if n, err, ready := r.replay(p); ready {
		return n, err
	}
	b := r.body
	b.reading.Lock()
	defer b.reading.Unlock()
	if r.closed.Load() {
		return 0, http.ErrBodyReadAfterClose
	}
	if n, err, ready := r.replay(p); ready {
		return n, err
	}
	n, err := b.src.Read(p)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.err = err
	if len(b.kept)+n > keepLimit {
		b.over.Store(true)
	}
	if b.over.Load() && !r.closed.Load() {
		b.kept, r.at = nil, 0
	} else {
		b.kept = append(b.kept, p[:n]...)
		r.at = len(b.kept)
	}
	return n, err
}

func (r *bodyReader) Close() error {
	r.closed.Store(true)
	return nil
}
