package tuya

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

type sentSegment struct {
	conversation   uint32
	command        byte
	sequenceNumber uint32
	message        []byte
}

func decodeSentSegment(t *testing.T, c *TuyaKCPClient, packet []byte) sentSegment {
	t.Helper()
	if !c.validAuthenticator(packet) {
		t.Fatal("sent packet has no valid HMAC")
	}
	payloadLength := binary.LittleEndian.Uint32(packet[20:24])
	message, err := c.decryptSegment(packet[24 : 24+payloadLength])
	if err != nil {
		t.Fatal(err)
	}
	return sentSegment{
		conversation:   binary.LittleEndian.Uint32(packet[0:4]),
		command:        packet[4],
		sequenceNumber: binary.LittleEndian.Uint32(packet[12:16]),
		message:        message,
	}
}

func sentSegments(t *testing.T, c *TuyaKCPClient) []sentSegment {
	t.Helper()
	var segments []sentSegment
	for _, packet := range c.conn.(*recordingConn).writes {
		segments = append(segments, decodeSentSegment(t, c, packet))
	}
	return segments
}

// cameraSegment builds a segment as the camera sends it, with an empty payload.
func cameraSegment(c *TuyaKCPClient, conversation uint32, command byte, sequenceNumber, receiveCursor uint32) []byte {
	return c.buildAuthenticatedPacket(conversation, command, 0, 32, 0, sequenceNumber, receiveCursor, nil)
}

func TestStartTalkSendsSpeakerCommandOnControlConversation(t *testing.T) {
	c := newTestKCPClient(t)
	if err := c.StartTalk(); err != nil {
		t.Fatal(err)
	}
	if err := c.StopTalk(); err != nil {
		t.Fatal(err)
	}

	segments := sentSegments(t, c)
	if len(segments) != 2 {
		t.Fatalf("segments = %d, want 2", len(segments))
	}
	wantMessages := [][]byte{
		{0x78, 0x56, 0x34, 0x12, 0x06, 0, 0x01, 0, 0, 0, 0, 0, 0x08, 0, 0, 0, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{0x78, 0x56, 0x34, 0x12, 0x07, 0, 0x01, 0, 0, 0, 0, 0, 0x08, 0, 0, 0, 0x08, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0, 0},
	}
	for i, segment := range segments {
		if segment.conversation != 0 || segment.command != 0x51 {
			t.Fatalf("segment %d: conversation %d command %#x, want a PUSH on conversation 0", i, segment.conversation, segment.command)
		}
		// The media start used sequence numbers 0 to 4.
		if want := uint32(5 + i); segment.sequenceNumber != want {
			t.Fatalf("segment %d: sequence number %d, want %d", i, segment.sequenceNumber, want)
		}
		if !bytes.Equal(segment.message, wantMessages[i]) {
			t.Fatalf("segment %d: message %x, want %x", i, segment.message, wantMessages[i])
		}
	}
}

func TestSendTalkAudioFrameCarriesStartRequestID(t *testing.T) {
	c := newTestKCPClient(t)
	if err := c.StartTalk(); err != nil {
		t.Fatal(err)
	}
	audio := bytes.Repeat([]byte{0xff}, TalkAudioFrameLength)
	if err := c.SendTalkAudio(audio); err != nil {
		t.Fatal(err)
	}

	segment := sentSegments(t, c)[1]
	if segment.conversation != 2 || segment.command != 0x51 || segment.sequenceNumber != 0 {
		t.Fatalf("talk audio went out as conversation %d command %#x sequence %d, want PUSH 0 on conversation 2",
			segment.conversation, segment.command, segment.sequenceNumber)
	}
	header := segment.message[:talkAudioHeaderLength]
	wantFields := []uint32{0x12345678, 0x00010006, 0x85, 0, 1, 0}
	for i, want := range wantFields {
		if got := binary.LittleEndian.Uint32(header[4*i : 4*i+4]); got != want {
			t.Fatalf("header field %d = %#x, want %#x", i, got, want)
		}
	}
	if got := binary.LittleEndian.Uint32(header[28:32]); got != TalkAudioFrameLength {
		t.Fatalf("header length = %d, want %d", got, TalkAudioFrameLength)
	}
	if !bytes.Equal(segment.message[talkAudioHeaderLength:], audio) {
		t.Fatal("frame does not carry the audio")
	}
}

func TestCameraAudioSegmentConfirmsTalkAudio(t *testing.T) {
	c := newTestKCPClient(t)
	for i := 0; i < 3; i++ {
		if err := c.SendTalkAudio(make([]byte, TalkAudioFrameLength)); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.TalkSendStatistics().UnacknowledgedSegments; got != 3 {
		t.Fatalf("unacknowledged = %d, want 3", got)
	}

	// The camera's own audio PUSH on conversation 2 carries receive cursor 2:
	// it has read talk segments 0 and 1.
	c.processPacket(cameraSegment(c, kcpConversationTalkAudio, kcpCommandPush, 40, 2))

	statistics := c.TalkSendStatistics()
	if statistics.SentSegments != 3 || statistics.UnacknowledgedSegments != 1 || statistics.PeakUnacknowledged != 3 {
		t.Fatalf("statistics = %+v, want 3 sent, 1 unacknowledged, peak 3", statistics)
	}
}

func TestAcknowledgeSegmentConfirmsControlCommand(t *testing.T) {
	c := newTestKCPClient(t)
	if err := c.StartTalk(); err != nil {
		t.Fatal(err)
	}

	c.processPacket(cameraSegment(c, kcpConversationControl, kcpCommandAcknowledge, 5, 0))

	if got := len(c.sendChannels[kcpConversationControl].unacknowledged); got != 0 {
		t.Fatalf("unacknowledged control segments = %d, want 0", got)
	}
}

func TestSendTalkAudioRefusesPastUnacknowledgedLimit(t *testing.T) {
	c := newTestKCPClient(t)
	for i := 0; i < talkUnacknowledgedSegmentLimit; i++ {
		if err := c.SendTalkAudio(make([]byte, TalkAudioFrameLength)); err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
	}

	err := c.SendTalkAudio(make([]byte, TalkAudioFrameLength))

	if err == nil {
		t.Fatal("a frame past the limit was accepted")
	}
	for _, want := range []string{"conversation 2", "64 unacknowledged segments", "limit 64"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not name %q", err, want)
		}
	}
}

func TestStartTalkRefusesPastUnacknowledgedCommandLimit(t *testing.T) {
	c := newTestKCPClient(t)
	for i := 0; i < controlUnacknowledgedSegmentLimit; i++ {
		if err := c.StartTalk(); err != nil {
			t.Fatalf("command %d: %v", i, err)
		}
	}

	err := c.StartTalk()

	if err == nil {
		t.Fatal("a command past the limit was accepted")
	}
	for _, want := range []string{"conversation 0", "16 unacknowledged segments", "limit 16"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not name %q", err, want)
		}
	}
	if got := c.TalkSendStatistics().PeakUnacknowledgedCommands; got != controlUnacknowledgedSegmentLimit {
		t.Fatalf("largest unacknowledged command queue = %d, want %d", got, controlUnacknowledgedSegmentLimit)
	}
}

func TestUnacknowledgedSegmentIsRetransmitted(t *testing.T) {
	c := newTestKCPClient(t)
	if err := c.SendTalkAudio(make([]byte, TalkAudioFrameLength)); err != nil {
		t.Fatal(err)
	}
	writes := func() [][]byte { return c.conn.(*recordingConn).writes }

	c.retransmitUnacknowledgedSegments()
	if len(writes()) != 1 {
		t.Fatalf("writes = %d, want 1: the segment is not overdue yet", len(writes()))
	}

	c.sendChannels[kcpConversationTalkAudio].unacknowledged[0].lastSentAt = time.Now().Add(-kcpRetransmitAfter)
	c.retransmitUnacknowledgedSegments()
	if len(writes()) != 2 || !bytes.Equal(writes()[0], writes()[1]) {
		t.Fatalf("writes = %d, want the same segment twice", len(writes()))
	}
}
