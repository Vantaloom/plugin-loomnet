// Package heartbeat 隔几秒问一次对方还在不在。网络悄悄断掉时 QUIC 自己要四十多秒才发觉，
// 只断一个方向时还要加倍，这期间交给它的请求都会卡住。
package heartbeat

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"vantaloom.dev/sdk/go/loomwire"
)

type timing struct {
	every  time.Duration // 隔多久问一次
	hold   time.Duration // 欠着回答超过这么久，新的请求先等等
	silent time.Duration // 再久就不走这条线路，请求换别的
	giveUp time.Duration // 还不回答就断开，好让已经发出去的请求报错
}

var normal = timing{every: 5 * time.Second, hold: time.Second, silent: 3 * time.Second, giveUp: 10 * time.Second}

// ErrSilent 是对方好一会儿没有回答。
var ErrSilent = errors.New("对方没有回应")

type Beat struct {
	timing timing
	mu     sync.Mutex
	asked  time.Time     // 还没有回答的那次是什么时候问的，不欠时为零
	done   chan struct{} // 那次有了结果就关闭
}

// Watch 一直问到连接断开。
func Watch(conn *quic.Conn) *Beat { return watch(conn, normal) }

func watch(conn *quic.Conn, t timing) *Beat {
	b := &Beat{timing: t}
	go b.run(conn)
	return b
}

func (b *Beat) run(conn *quic.Conn) {
	// 手工配对时，对方核对完连接码才开始处理这条连接，第一次回答可能要等几分钟，所以不计时。
	if ask(conn.Context(), conn) != nil {
		return
	}
	for {
		select {
		case <-conn.Context().Done():
			return
		case <-time.After(b.timing.every):
		}
		ctx, cancel := context.WithTimeout(conn.Context(), b.timing.giveUp)
		done := make(chan struct{})
		b.owe(time.Now(), done)
		err := ask(ctx, conn)
		cancel()
		if err != nil {
			_ = conn.CloseWithError(0, ErrSilent.Error())
		}
		b.owe(time.Time{}, nil)
		close(done)
		if err != nil {
			return
		}
	}
}

func (b *Beat) owe(asked time.Time, done chan struct{}) {
	b.mu.Lock()
	b.asked, b.done = asked, done
	b.mu.Unlock()
}

// Alive 说这条线路现在能不能用。
func (b *Beat) Alive() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.asked.IsZero() || time.Since(b.asked) < b.timing.silent
}

// Ready 在把请求交给这条线路之前调用。返回错误时请求还没有送出，可以放心换一条。
func (b *Beat) Ready(ctx context.Context) error {
	b.mu.Lock()
	asked, done := b.asked, b.done
	b.mu.Unlock()
	if asked.IsZero() || time.Since(asked) < b.timing.hold {
		return nil
	}
	timer := time.NewTimer(time.Until(asked.Add(b.timing.silent)))
	defer timer.Stop()
	select {
	case <-done:
		return nil // 断开了的话，接下来打不开流
	case <-timer.C:
		return ErrSilent
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ask 问一次。对方不认得这个问题、直接拒绝，也算回答。
func ask(ctx context.Context, conn *quic.Conn) error {
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { st.CancelRead(0); st.CancelWrite(0) })
	defer stop()
	if _, err = st.Write([]byte{loomwire.StreamKindProbe}); err == nil {
		_ = st.Close()
		var answer json.RawMessage
		err = loomwire.ReadLenJSON(st, &answer)
	}
	st.CancelRead(0)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var refused *quic.StreamError
	if errors.As(err, &refused) && refused.Remote {
		return nil
	}
	return err
}
