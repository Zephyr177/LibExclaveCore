package libexclavecore

import "testing"

func BenchmarkPacketQueue(b *testing.B) {
	b.Run("pointer", func(b *testing.B) {
		packets := make(chan *packet, 16)
		done := make(chan struct{})
		go func() {
			for range packets {
			}
			close(done)
		}()

		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			packets <- &packet{}
		}
		b.StopTimer()
		close(packets)
		<-done
	})

	b.Run("value", func(b *testing.B) {
		packets := make(chan packet, 16)
		done := make(chan struct{})
		go func() {
			for range packets {
			}
			close(done)
		}()

		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			packets <- packet{}
		}
		b.StopTimer()
		close(packets)
		<-done
	})
}
