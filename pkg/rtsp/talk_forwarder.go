package rtsp

import (
	"sync"
	"time"

	"github.com/pion/rtp"

	"tuya-ipc-terminal/pkg/core"
	"tuya-ipc-terminal/pkg/tuya"
)

const (
	rtpPayloadTypePCMU = 0

	// A client sends backchannel audio as a steady stream of RTP packets.
	// go2rtc 1.9.14 left at most 67 ms between two packets (59 gaps measured
	// on 2026-12-03). Two seconds without a packet is 30 times that gap, so
	// the client has stopped talking.
	talkIdleTimeout = 2 * time.Second
)

// cameraSpeaker is the talk path of the camera connection.
type cameraSpeaker interface {
	StartTalk() error
	StopTalk() error
	SendTalkAudio(muLawAudio []byte) error
	TalkSendStatistics() tuya.TalkSendStatistics
}

// talkForwarder sends RTSP backchannel audio to the camera's speaker. It opens
// the speaker at the first packet and closes it when the client stops sending.
type talkForwarder struct {
	speaker     cameraSpeaker
	idleTimeout time.Duration

	mutex                             sync.Mutex
	isClosed                          bool
	isSpeakerOpen                     bool
	speakerOpenedAt                   time.Time
	lastAudioAt                       time.Time
	idleTimer                         *time.Timer
	pendingAudio                      []byte
	sentFrameCount                    int
	droppedFrameCount                 int
	hasReportedUnsupportedPayloadType bool
}

func newTalkForwarder(speaker cameraSpeaker) *talkForwarder {
	return &talkForwarder{speaker: speaker, idleTimeout: talkIdleTimeout}
}

// ForwardBackchannelAudio takes one RTP packet from an RTSP client.
func (f *talkForwarder) ForwardBackchannelAudio(packet *rtp.Packet) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.isClosed || len(packet.Payload) == 0 {
		return
	}
	if packet.PayloadType != rtpPayloadTypePCMU {
		if !f.hasReportedUnsupportedPayloadType {
			f.hasReportedUnsupportedPayloadType = true
			core.Logger.Warn().Msgf(
				"Dropping backchannel audio with RTP payload type %d: the camera's speaker takes PCMU/8000 (payload type %d) only",
				packet.PayloadType, rtpPayloadTypePCMU)
		}
		return
	}
	if !f.isSpeakerOpen && !f.openSpeakerLocked() {
		return
	}

	f.lastAudioAt = time.Now()
	f.pendingAudio = append(f.pendingAudio, packet.Payload...)
	for len(f.pendingAudio) >= tuya.TalkAudioFrameLength {
		f.sendFrameLocked(f.pendingAudio[:tuya.TalkAudioFrameLength])
		f.pendingAudio = f.pendingAudio[tuya.TalkAudioFrameLength:]
	}
}

// Close closes the speaker and drops every later packet.
func (f *talkForwarder) Close() {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.isClosed = true
	if f.isSpeakerOpen {
		f.closeSpeakerLocked()
	}
}

func (f *talkForwarder) openSpeakerLocked() bool {
	if err := f.speaker.StartTalk(); err != nil {
		core.Logger.Warn().Err(err).Msg("Could not open the camera's speaker")
		return false
	}
	f.isSpeakerOpen = true
	f.speakerOpenedAt = time.Now()
	f.pendingAudio = f.pendingAudio[:0]
	f.sentFrameCount = 0
	f.droppedFrameCount = 0
	f.idleTimer = time.AfterFunc(f.idleTimeout, f.closeSpeakerWhenIdle)
	core.Logger.Info().Msg("Camera speaker opened for backchannel audio")
	return true
}

// sendFrameLocked sends one frame. A frame the camera connection refuses is
// dropped: the speaker stays open, so the refusal is reported once and not
// once per frame.
func (f *talkForwarder) sendFrameLocked(muLawAudio []byte) {
	if err := f.speaker.SendTalkAudio(muLawAudio); err != nil {
		if f.droppedFrameCount == 0 {
			core.Logger.Warn().Err(err).Msg("Dropping backchannel audio")
		}
		f.droppedFrameCount++
		return
	}
	f.sentFrameCount++
}

func (f *talkForwarder) closeSpeakerWhenIdle() {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if !f.isSpeakerOpen {
		return
	}
	if idleFor := time.Since(f.lastAudioAt); idleFor < f.idleTimeout {
		f.idleTimer = time.AfterFunc(f.idleTimeout-idleFor, f.closeSpeakerWhenIdle)
		return
	}
	f.closeSpeakerLocked()
}

func (f *talkForwarder) closeSpeakerLocked() {
	if f.idleTimer != nil {
		f.idleTimer.Stop()
		f.idleTimer = nil
	}
	if len(f.pendingAudio) > 0 {
		f.sendFrameLocked(f.pendingAudio)
		f.pendingAudio = f.pendingAudio[:0]
	}
	if err := f.speaker.StopTalk(); err != nil {
		core.Logger.Warn().Err(err).Msg("Could not close the camera's speaker")
	}
	f.isSpeakerOpen = false
	statistics := f.speaker.TalkSendStatistics()
	core.Logger.Info().Msgf(
		"Camera speaker closed after %.1f s: %d frames sent, %d dropped, %d not yet confirmed by the camera, largest unconfirmed queue %d frames and %d commands",
		time.Since(f.speakerOpenedAt).Seconds(), f.sentFrameCount, f.droppedFrameCount,
		statistics.UnacknowledgedSegments, statistics.PeakUnacknowledged, statistics.PeakUnacknowledgedCommands)
}
