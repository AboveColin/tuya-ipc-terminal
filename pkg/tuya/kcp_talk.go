package tuya

// Talk audio: the path from the bridge to the camera's speaker.
//
// Wire format read from libThingCameraSDK.so of the Philips Pet Series app
// (arm64) and measured against the PAW5320 feeder on 2026-12-03:
//   - IOCtrlAudioSpeaker sends command 8 with payload {0, 0} on KCP
//     conversation 0 to open the speaker, and {0, 1} to close it. The camera
//     answers each with {0, 1}.
//   - SendAudioData puts a 32-byte header
//     {magic, id, codec, sample rate, sample width, channels, timestamp, length}
//     in front of each audio frame and sends it on conversation N*10+2, which
//     is conversation 2 here. The id is the request id of the command that
//     opened the speaker.
//   - SendAudioTalkData sends G.711 mu-law (codec 0x85) in frames of 320 bytes
//     to a camera that reports 8 kHz audio, as this one does.
//   - The camera sends no ACK segment on conversation 2. It confirms talk
//     audio through the receive cursor of its own audio segments on that
//     conversation: 292 of 292 frames were confirmed that way, 0 by an ACK.
//   - Conversation 3 does send ACK segments, but nothing reads it: its
//     advertised window fell from 320 to 0 and the speaker stayed silent.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"

	"tuya-ipc-terminal/pkg/core"
)

const (
	kcpConversationControl   uint32 = 0
	kcpConversationTalkAudio uint32 = 2

	kcpCommandPush        byte   = 0x51
	kcpCommandAcknowledge byte   = 0x52
	kcpAdvertisedWindow   uint16 = 512
	kcpRetransmitAfter           = 500 * time.Millisecond

	// The media start uses sequence numbers 0 to 4 on the control conversation
	// and request numbers up to 5 (performHandshake).
	mediaStartSegmentCount         uint32 = 5
	highestMediaStartRequestNumber uint32 = 5

	immMagic                     = 0x12345678
	immRequestIDSession   uint32 = 0x00010000
	immCommandTalk        uint16 = 8
	talkOperationStart    uint32 = 0
	talkOperationStop     uint32 = 1
	talkAudioHeaderLength        = 32
	talkCodecG711MuLaw    uint32 = 0x85
	talkSampleRate8kHz    uint32 = 0
	talkSampleWidth16Bit  uint32 = 1
	talkChannelLayoutMono uint32 = 0

	// TalkAudioFrameLength is the frame size the camera's own app sends: 320
	// bytes of G.711, which is 40 ms at 8 kHz.
	TalkAudioFrameLength = 320

	// The camera advertises a window of 31 to 32 segments on the talk
	// conversation, and the largest unconfirmed queue measured while it played
	// 292 frames was 4 segments (2026-12-03). 64 segments is 2.56 s of audio
	// that the camera has not confirmed.
	talkUnacknowledgedSegmentLimit = 64

	// Opening and closing the speaker sends 2 commands. The camera acknowledged
	// each one before the next was sent: the largest unacknowledged queue was 1
	// command in three sessions that sent 8 commands (2026-12-03). 16 commands
	// is 8 times opening and closing the speaker without one acknowledgement.
	controlUnacknowledgedSegmentLimit = 16
)

// kcpSendChannel holds the segments of one KCP conversation that the camera
// has not acknowledged yet.
type kcpSendChannel struct {
	nextSequenceNumber uint32
	unacknowledged     map[uint32]*kcpSentSegment
	peakUnacknowledged int
}

type kcpSentSegment struct {
	packet     []byte
	lastSentAt time.Time
}

// TalkSendStatistics counts the segments of the talk conversation and the
// largest queue of commands the camera had not acknowledged.
type TalkSendStatistics struct {
	SentSegments               uint32
	UnacknowledgedSegments     int
	PeakUnacknowledged         int
	PeakUnacknowledgedCommands int
}

// sendChannelLocked returns the send channel of a conversation. The caller
// holds c.mu.
func (c *TuyaKCPClient) sendChannelLocked(conversation uint32) *kcpSendChannel {
	if c.sendChannels == nil {
		c.sendChannels = make(map[uint32]*kcpSendChannel)
	}
	channel := c.sendChannels[conversation]
	if channel == nil {
		channel = &kcpSendChannel{unacknowledged: make(map[uint32]*kcpSentSegment)}
		if conversation == kcpConversationControl {
			channel.nextSequenceNumber = mediaStartSegmentCount
		}
		c.sendChannels[conversation] = channel
	}
	return channel
}

// sendReliable encrypts one message, sends it as a KCP PUSH and keeps it for
// retransmission until the camera acknowledges it. It refuses the message when
// unacknowledgedLimit segments of the conversation are still unacknowledged.
func (c *TuyaKCPClient) sendReliable(conversation uint32, plaintext []byte, unacknowledgedLimit int) error {
	encrypted, err := c.encryptSegment(plaintext)
	if err != nil {
		return err
	}

	c.mu.Lock()
	if c.closed || c.conn == nil {
		c.mu.Unlock()
		return fmt.Errorf("KCP client is not connected")
	}
	channel := c.sendChannelLocked(conversation)
	if len(channel.unacknowledged) >= unacknowledgedLimit {
		c.mu.Unlock()
		return fmt.Errorf(
			"KCP conversation %d has %d unacknowledged segments (limit %d): the camera stopped acknowledging",
			conversation, len(channel.unacknowledged), unacknowledgedLimit)
	}
	sequenceNumber := channel.nextSequenceNumber
	channel.nextSequenceNumber++
	var receiveCursor uint32
	if receiveChannel := c.channels[conversation]; receiveChannel != nil {
		receiveCursor = receiveChannel.nextSN
	}
	packet := c.buildAuthenticatedPacket(conversation, kcpCommandPush, 0, kcpAdvertisedWindow,
		monotonicMilliseconds(), sequenceNumber, receiveCursor, encrypted)
	channel.unacknowledged[sequenceNumber] = &kcpSentSegment{packet: packet, lastSentAt: time.Now()}
	if len(channel.unacknowledged) > channel.peakUnacknowledged {
		channel.peakUnacknowledged = len(channel.unacknowledged)
	}
	conn := c.conn
	c.mu.Unlock()

	_, err = conn.Write(packet)
	return err
}

// encryptSegment returns a random IV followed by the AES-128-CBC ciphertext of
// the PKCS#7 padded plaintext.
func (c *TuyaKCPClient) encryptSegment(plaintext []byte) ([]byte, error) {
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("generate CBC IV: %w", err)
	}
	paddingLength := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := make([]byte, len(plaintext)+paddingLength)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(paddingLength)
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(c.block, iv).CryptBlocks(ciphertext, padded)
	return append(iv, ciphertext...), nil
}

// acknowledgeSentSegments drops the segments the camera confirmed: the one
// named by an ACK, and every segment below the camera's receive cursor.
func (c *TuyaKCPClient) acknowledgeSentSegments(conversation uint32, acknowledged *uint32, cameraReceiveCursor uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	channel := c.sendChannels[conversation]
	if channel == nil {
		return
	}
	if acknowledged != nil {
		delete(channel.unacknowledged, *acknowledged)
	}
	for sequenceNumber := range channel.unacknowledged {
		if sequenceNumber < cameraReceiveCursor {
			delete(channel.unacknowledged, sequenceNumber)
		}
	}
}

// retransmitUnacknowledgedSegments resends every segment that has waited
// longer than kcpRetransmitAfter. KCP delivers in order, so one lost segment
// would otherwise stall everything sent after it.
func (c *TuyaKCPClient) retransmitUnacknowledgedSegments() {
	now := time.Now()
	var overdue [][]byte
	c.mu.Lock()
	for _, channel := range c.sendChannels {
		for _, segment := range channel.unacknowledged {
			if now.Sub(segment.lastSentAt) >= kcpRetransmitAfter {
				segment.lastSentAt = now
				overdue = append(overdue, segment.packet)
			}
		}
	}
	conn := c.conn
	c.mu.Unlock()
	for _, packet := range overdue {
		if _, err := conn.Write(packet); err != nil {
			core.Logger.Trace().Err(err).Msg("KCP retransmit failed")
			return
		}
	}
}

// sendControlCommand sends one command on the control conversation and returns
// the request id it used.
func (c *TuyaKCPClient) sendControlCommand(command uint16, payload []byte) (uint32, error) {
	c.mu.Lock()
	c.controlRequestCount++
	requestID := immRequestIDSession | (highestMediaStartRequestNumber + c.controlRequestCount)
	c.mu.Unlock()

	message := make([]byte, 20+len(payload))
	binary.LittleEndian.PutUint32(message[0:4], immMagic)
	binary.LittleEndian.PutUint32(message[4:8], requestID)
	binary.LittleEndian.PutUint16(message[12:14], command)
	binary.LittleEndian.PutUint32(message[16:20], uint32(len(payload)))
	copy(message[20:], payload)
	return requestID, c.sendReliable(kcpConversationControl, message, controlUnacknowledgedSegmentLimit)
}

func (c *TuyaKCPClient) sendTalkOperation(operation uint32) (uint32, error) {
	payload := make([]byte, 8)
	binary.LittleEndian.PutUint32(payload[4:8], operation)
	return c.sendControlCommand(immCommandTalk, payload)
}

// StartTalk asks the camera to open its speaker.
func (c *TuyaKCPClient) StartTalk() error {
	requestID, err := c.sendTalkOperation(talkOperationStart)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.talkRequestID = requestID
	c.mu.Unlock()
	return nil
}

// StopTalk asks the camera to close its speaker.
func (c *TuyaKCPClient) StopTalk() error {
	_, err := c.sendTalkOperation(talkOperationStop)
	return err
}

// SendTalkAudio sends one frame of 8 kHz mono G.711 mu-law to the camera's
// speaker. StartTalk must have been called first.
func (c *TuyaKCPClient) SendTalkAudio(muLawAudio []byte) error {
	c.mu.Lock()
	talkRequestID := c.talkRequestID
	c.mu.Unlock()

	frame := make([]byte, talkAudioHeaderLength+len(muLawAudio))
	binary.LittleEndian.PutUint32(frame[0:4], immMagic)
	binary.LittleEndian.PutUint32(frame[4:8], talkRequestID)
	binary.LittleEndian.PutUint32(frame[8:12], talkCodecG711MuLaw)
	binary.LittleEndian.PutUint32(frame[12:16], talkSampleRate8kHz)
	binary.LittleEndian.PutUint32(frame[16:20], talkSampleWidth16Bit)
	binary.LittleEndian.PutUint32(frame[20:24], talkChannelLayoutMono)
	binary.LittleEndian.PutUint32(frame[24:28], uint32(time.Now().UnixMilli()))
	binary.LittleEndian.PutUint32(frame[28:32], uint32(len(muLawAudio)))
	copy(frame[talkAudioHeaderLength:], muLawAudio)
	return c.sendReliable(kcpConversationTalkAudio, frame, talkUnacknowledgedSegmentLimit)
}

// TalkSendStatistics reports how many talk segments were sent, how many the
// camera has not acknowledged, and the largest unacknowledged queue so far.
func (c *TuyaKCPClient) TalkSendStatistics() TalkSendStatistics {
	c.mu.Lock()
	defer c.mu.Unlock()
	statistics := TalkSendStatistics{}
	if channel := c.sendChannels[kcpConversationTalkAudio]; channel != nil {
		statistics.SentSegments = channel.nextSequenceNumber
		statistics.UnacknowledgedSegments = len(channel.unacknowledged)
		statistics.PeakUnacknowledged = channel.peakUnacknowledged
	}
	if channel := c.sendChannels[kcpConversationControl]; channel != nil {
		statistics.PeakUnacknowledgedCommands = channel.peakUnacknowledged
	}
	return statistics
}
