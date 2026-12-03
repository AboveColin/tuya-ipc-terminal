package rtsp

import (
	"bufio"
	"bytes"
	"strings"
	"testing"

	"github.com/pion/rtp"

	"tuya-ipc-terminal/pkg/storage"
)

const backchannelSection = "m=audio 0 RTP/AVP 0\r\n" +
	"a=rtpmap:0 PCMU/8000\r\n" +
	"a=control:rtsp://bridge/camera/backchannel\r\n" +
	"a=sendonly\r\n"

func philipsCamera(t *testing.T) *storage.CameraInfo {
	t.Helper()
	t.Setenv("PETSERIES_DEVICE_ID", "test-device")
	return &storage.CameraInfo{DeviceID: "test-device", Skill: "{}"}
}

func TestPhilipsSDPOffersBackchannelWhenRequested(t *testing.T) {
	sdp := (&RTSPServer{}).generateSDP(philipsCamera(t), "rtsp://bridge/camera", true)

	if !strings.HasSuffix(sdp, backchannelSection) {
		t.Fatalf("SDP does not end with the PCMU backchannel section:\n%s", sdp)
	}
}

func TestPhilipsSDPHasNoBackchannelWhenNotRequested(t *testing.T) {
	sdp := (&RTSPServer{}).generateSDP(philipsCamera(t), "rtsp://bridge/camera", false)

	if strings.Contains(sdp, "backchannel") || strings.Contains(sdp, "sendonly") {
		t.Fatalf("SDP offers a backchannel the client did not ask for:\n%s", sdp)
	}
	if got := strings.Count(sdp, "m="); got != 2 {
		t.Fatalf("media sections = %d, want 2 (video and audio)", got)
	}
}

func TestRequestsBackchannelReadsRequireHeader(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{"onvif tag", map[string]string{"Require": "www.onvif.org/ver20/backchannel"}, true},
		{"lower-case header name", map[string]string{"require": "www.onvif.org/ver20/backchannel"}, true},
		{"one of several features", map[string]string{"Require": "implicit-play, www.onvif.org/ver20/backchannel"}, true},
		{"other feature", map[string]string{"Require": "implicit-play"}, false},
		{"longer feature tag", map[string]string{"Require": "www.onvif.org/ver20/backchannel-extra"}, false},
		{"no header", map[string]string{"CSeq": "2"}, false},
	}
	for _, c := range cases {
		if got := requestsBackchannel(&RTSPRequest{Headers: c.headers}); got != c.want {
			t.Errorf("%s: requestsBackchannel = %v, want %v", c.name, got, c.want)
		}
	}
}

func interleavedBackchannelClient(t *testing.T, channel byte, forwarded *int) *RTSPClient {
	t.Helper()
	rtpPacket, err := (&rtp.Packet{Header: rtp.Header{Version: 2, PayloadType: rtpPayloadTypePCMU}, Payload: make([]byte, 320)}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	frame := append([]byte{'$', channel, byte(len(rtpPacket) >> 8), byte(len(rtpPacket))}, rtpPacket...)
	forwarder := &RTPForwarder{OnBackchannelAudio: func(*rtp.Packet) { *forwarded++ }}
	return &RTSPClient{
		reader:              bufio.NewReader(bytes.NewReader(frame)),
		backAudioRTPChannel: channel,
		stream:              &CameraStream{webrtcBridge: &WebRTCBridge{rtpForwarder: forwarder}},
	}
}

func TestInterleavedAudioIsForwardedAfterBackchannelSetup(t *testing.T) {
	forwarded := 0
	client := interleavedBackchannelClient(t, 4, &forwarded)
	client.hasBackchannelTrack = true

	if err := (&RTSPServer{}).handleInterleavedRTP(client); err != nil {
		t.Fatal(err)
	}

	if forwarded != 1 {
		t.Fatalf("forwarded %d packets, want 1", forwarded)
	}
}

func TestInterleavedAudioIsDroppedWithoutBackchannelSetup(t *testing.T) {
	forwarded := 0
	client := interleavedBackchannelClient(t, 4, &forwarded)

	if err := (&RTSPServer{}).handleInterleavedRTP(client); err != nil {
		t.Fatal(err)
	}

	if forwarded != 0 {
		t.Fatalf("forwarded %d packets from a client that never set up the backchannel, want 0", forwarded)
	}
}

func TestBackchannelAudioBeforeCameraConnectionIsCounted(t *testing.T) {
	t.Setenv("PETSERIES_DEVICE_ID", "feeder")
	bridge := &WebRTCBridge{camera: &storage.CameraInfo{DeviceID: "feeder"}}

	bridge.ForwardBackchannelAudioPacket(&rtp.Packet{Payload: make([]byte, 320)})
	bridge.ForwardBackchannelAudioPacket(&rtp.Packet{Payload: make([]byte, 320)})

	if got := bridge.backchannelPacketsBeforeConnection.Load(); got != 2 {
		t.Fatalf("counted %d packets before the camera connection, want 2", got)
	}
}
