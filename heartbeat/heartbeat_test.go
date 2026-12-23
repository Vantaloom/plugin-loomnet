package heartbeat

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"vantaloom.dev/sdk/go/loomwire"
)

var quick = timing{every: 100 * time.Millisecond, hold: 50 * time.Millisecond, silent: 200 * time.Millisecond, giveUp: 700 * time.Millisecond}

// lossy 收到 lost 后把发出去的包都丢掉，发送方看不出来。
type lossy struct {
	net.PacketConn
	lost atomic.Bool
}

func (l *lossy) WriteTo(p []byte, to net.Addr) (int, error) {
	if l.lost.Load() {
		return len(p), nil
	}
	return l.PacketConn.WriteTo(p, to)
}

func connect(t *testing.T, answer func(*quic.Stream)) (near, far *lossy, conn *quic.Conn) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	open := func() *lossy {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return &lossy{PacketConn: c}
	}
	near, far = open(), open()
	cfg := &quic.Config{MaxIdleTimeout: 45 * time.Second, KeepAlivePeriod: 100 * time.Millisecond}
	ln, err := quic.Listen(far, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"t"}}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept(t.Context())
		if err != nil {
			return
		}
		for {
			st, err := c.AcceptStream(t.Context())
			if err != nil {
				return
			}
			go answer(st)
		}
	}()
	conn, err = quic.Dial(t.Context(), near, far.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	return near, far, conn
}

func present(st *quic.Stream) {
	_, _ = io.ReadFull(st, make([]byte, 1))
	_ = loomwire.WriteLenJSON(st, map[string]string{"nodeId": "b"})
	_ = st.Close()
}

func TestALinkThatWentSilentIsNotUsed(t *testing.T) {
	for name, lose := range map[string]func(near, far *lossy){
		"两个方向都断":  func(near, far *lossy) { near.lost.Store(true); far.lost.Store(true) },
		"只断去的方向":  func(near, _ *lossy) { near.lost.Store(true) },
		"只断回来的方向": func(_, far *lossy) { far.lost.Store(true) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			near, far, conn := connect(t, present)
			b := watch(conn, quick)
			for range 10 {
				time.Sleep(60 * time.Millisecond)
				if err := b.Ready(t.Context()); err != nil || !b.Alive() {
					t.Fatal("好的线路被当成断了：", err)
				}
			}
			lose(near, far)
			time.Sleep(quick.every + quick.silent + 100*time.Millisecond)
			start := time.Now()
			if err := b.Ready(t.Context()); !errors.Is(err, ErrSilent) || b.Alive() || time.Since(start) > 50*time.Millisecond {
				t.Fatal("断了的线路还在用：", err, b.Alive(), time.Since(start))
			}
			select {
			case <-conn.Context().Done():
			case <-time.After(2 * time.Second):
				t.Fatal("一直没有断开，发出去的请求会卡住")
			}
		})
	}
}

func TestAShortGapIsForgiven(t *testing.T) {
	near, _, conn := connect(t, present)
	b := watch(conn, quick)
	time.Sleep(50 * time.Millisecond)
	near.lost.Store(true)
	time.Sleep(quick.every + quick.silent + 50*time.Millisecond)
	if b.Alive() {
		t.Fatal("没有发觉")
	}
	near.lost.Store(false)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for !b.Alive() {
		if ctx.Err() != nil || conn.Context().Err() != nil {
			t.Fatal("网络好了却没有接着用")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// 手工配对时，对方要等用户贴完连接码才开始回答；更早的版本不认得的问题会直接拒绝。
func TestALinkIsKeptWhileTheFirstAnswerIsPending(t *testing.T) {
	_, _, conn := connect(t, func(*quic.Stream) {})
	b := watch(conn, quick)
	time.Sleep(quick.giveUp + 300*time.Millisecond)
	if conn.Context().Err() != nil || !b.Alive() || b.Ready(t.Context()) != nil {
		t.Fatal("还没开始回答就断开了")
	}
}

func TestARefusalIsAnAnswer(t *testing.T) {
	_, _, conn := connect(t, func(st *quic.Stream) { st.CancelRead(1); st.CancelWrite(1) })
	b := watch(conn, quick)
	time.Sleep(quick.giveUp + 300*time.Millisecond)
	if conn.Context().Err() != nil || !b.Alive() {
		t.Fatal("对方还在，却断开了")
	}
}
