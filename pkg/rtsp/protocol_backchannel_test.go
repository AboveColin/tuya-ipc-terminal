package rtsp

import (
	"strings"
	"testing"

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
		{"other feature", map[string]string{"Require": "implicit-play"}, false},
		{"no header", map[string]string{"CSeq": "2"}, false},
	}
	for _, c := range cases {
		if got := requestsBackchannel(&RTSPRequest{Headers: c.headers}); got != c.want {
			t.Errorf("%s: requestsBackchannel = %v, want %v", c.name, got, c.want)
		}
	}
}
