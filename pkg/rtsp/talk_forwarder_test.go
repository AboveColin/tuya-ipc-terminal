package rtsp

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/pion/rtp"

	"tuya-ipc-terminal/pkg/tuya"
)

type recordingSpeaker struct {
	calls        []string
	frames       [][]byte
	sendError    error
	startError   error
	startedCount int
}

func (s *recordingSpeaker) StartTalk() error {
	s.calls = append(s.calls, "start")
	s.startedCount++
	return s.startError
}

func (s *recordingSpeaker) StopTalk() error {
	s.calls = append(s.calls, "stop")
	return nil
}

func (s *recordingSpeaker) SendTalkAudio(muLawAudio []byte) error {
	if s.sendError != nil {
		return s.sendError
	}
	s.calls = append(s.calls, "audio")
	s.frames = append(s.frames, append([]byte(nil), muLawAudio...))
	return nil
}

func (s *recordingSpeaker) TalkSendStatistics() tuya.TalkSendStatistics {
	return tuya.TalkSendStatistics{}
}

func pcmuPacket(payload []byte) *rtp.Packet {
	return &rtp.Packet{Header: rtp.Header{PayloadType: rtpPayloadTypePCMU}, Payload: payload}
}

func numberedAudio(length int, first byte) []byte {
	audio := make([]byte, length)
	for i := range audio {
		audio[i] = first + byte(i)
	}
	return audio
}

func TestTalkForwarderOpensSpeakerBeforeFirstFrame(t *testing.T) {
	speaker := &recordingSpeaker{}
	forwarder := newTalkForwarder(speaker)
	defer forwarder.Close()

	forwarder.ForwardBackchannelAudio(pcmuPacket(make([]byte, tuya.TalkAudioFrameLength)))

	if want := []string{"start", "audio"}; !equalStrings(speaker.calls, want) {
		t.Fatalf("calls = %v, want %v", speaker.calls, want)
	}
}

func TestTalkForwarderJoinsPacketsIntoFullFrames(t *testing.T) {
	speaker := &recordingSpeaker{}
	forwarder := newTalkForwarder(speaker)
	defer forwarder.Close()

	audio := numberedAudio(800, 0)
	for offset := 0; offset < len(audio); offset += 160 {
		forwarder.ForwardBackchannelAudio(pcmuPacket(audio[offset : offset+160]))
	}

	if len(speaker.frames) != 2 {
		t.Fatalf("frames = %d, want 2 (800 bytes hold 2 frames of %d)", len(speaker.frames), tuya.TalkAudioFrameLength)
	}
	if !bytes.Equal(speaker.frames[0], audio[:320]) || !bytes.Equal(speaker.frames[1], audio[320:640]) {
		t.Fatal("frames do not carry the audio in order")
	}
}

func TestTalkForwarderSplitsLargePacket(t *testing.T) {
	speaker := &recordingSpeaker{}
	forwarder := newTalkForwarder(speaker)
	defer forwarder.Close()

	forwarder.ForwardBackchannelAudio(pcmuPacket(make([]byte, 1024)))

	if len(speaker.frames) != 3 {
		t.Fatalf("frames = %d, want 3 (1024 bytes hold 3 frames of %d)", len(speaker.frames), tuya.TalkAudioFrameLength)
	}
}

func TestTalkForwarderCloseSendsRemainderThenStops(t *testing.T) {
	speaker := &recordingSpeaker{}
	forwarder := newTalkForwarder(speaker)
	audio := numberedAudio(400, 7)

	forwarder.ForwardBackchannelAudio(pcmuPacket(audio))
	forwarder.Close()

	if want := []string{"start", "audio", "audio", "stop"}; !equalStrings(speaker.calls, want) {
		t.Fatalf("calls = %v, want %v", speaker.calls, want)
	}
	if !bytes.Equal(speaker.frames[1], audio[320:]) {
		t.Fatalf("last frame has %d bytes, want the remaining 80", len(speaker.frames[1]))
	}

	forwarder.ForwardBackchannelAudio(pcmuPacket(audio))
	if speaker.startedCount != 1 {
		t.Fatal("a closed forwarder opened the speaker again")
	}
}

func TestTalkForwarderDropsOtherPayloadTypes(t *testing.T) {
	speaker := &recordingSpeaker{}
	forwarder := newTalkForwarder(speaker)
	defer forwarder.Close()

	forwarder.ForwardBackchannelAudio(&rtp.Packet{Header: rtp.Header{PayloadType: 8}, Payload: make([]byte, 320)})

	if len(speaker.calls) != 0 {
		t.Fatalf("calls = %v, want none for PCMA", speaker.calls)
	}
}

func TestTalkForwarderClosesSpeakerWhenClientStopsSending(t *testing.T) {
	speaker := &recordingSpeaker{}
	forwarder := newTalkForwarder(speaker)
	defer forwarder.Close()
	forwarder.ForwardBackchannelAudio(pcmuPacket(make([]byte, 320)))

	forwarder.closeSpeakerWhenIdle()
	if speaker.calls[len(speaker.calls)-1] == "stop" {
		t.Fatal("speaker closed while the client was still sending")
	}

	forwarder.mutex.Lock()
	forwarder.lastAudioAt = time.Now().Add(-forwarder.idleTimeout)
	forwarder.mutex.Unlock()
	forwarder.closeSpeakerWhenIdle()
	if speaker.calls[len(speaker.calls)-1] != "stop" {
		t.Fatalf("calls = %v, want a stop after the idle timeout", speaker.calls)
	}

	forwarder.ForwardBackchannelAudio(pcmuPacket(make([]byte, 320)))
	if speaker.startedCount != 2 {
		t.Fatalf("speaker opened %d times, want 2: new audio opens it again", speaker.startedCount)
	}
}

func TestTalkForwarderKeepsSpeakerOpenWhenFramesAreRefused(t *testing.T) {
	speaker := &recordingSpeaker{sendError: errors.New("unacknowledged limit")}
	forwarder := newTalkForwarder(speaker)
	defer forwarder.Close()

	for i := 0; i < 5; i++ {
		forwarder.ForwardBackchannelAudio(pcmuPacket(make([]byte, 320)))
	}

	if speaker.startedCount != 1 {
		t.Fatalf("speaker opened %d times, want 1", speaker.startedCount)
	}
	if forwarder.droppedFrameCount != 5 {
		t.Fatalf("dropped frames = %d, want 5", forwarder.droppedFrameCount)
	}
}

func TestTalkForwarderRetriesOpeningSpeaker(t *testing.T) {
	speaker := &recordingSpeaker{startError: errors.New("not connected")}
	forwarder := newTalkForwarder(speaker)
	defer forwarder.Close()

	forwarder.ForwardBackchannelAudio(pcmuPacket(make([]byte, 320)))
	speaker.startError = nil
	forwarder.ForwardBackchannelAudio(pcmuPacket(make([]byte, 320)))

	if len(speaker.frames) != 1 {
		t.Fatalf("frames = %d, want 1 after the speaker opened at the second packet", len(speaker.frames))
	}
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
