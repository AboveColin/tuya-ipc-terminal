package rtsp

import "strings"

// parsePathAliases reads a comma-separated list of RTSP paths.
func parsePathAliases(list string) map[string]bool {
	aliases := make(map[string]bool)
	for _, path := range strings.Split(list, ",") {
		path = strings.TrimSpace(path)
		if strings.HasPrefix(path, "/") && path != "/" {
			aliases[path] = true
		}
	}
	return aliases
}

// SetPathAliases makes the server also answer to other paths for one camera.
// A feeder gets a new device ID when it moves to another app, and the path
// holds that ID. Each alias is listed on purpose: the stream has no password,
// so the ID in the path is what keeps others on the network out.
func (s *RTSPServer) SetPathAliases(cameraPath string, aliasList string) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.aliasedPath = cameraPath
	s.pathAliases = parsePathAliases(aliasList)
}

// resolvePathAlias returns the camera's own path for an alias, or path itself.
func (s *RTSPServer) resolvePathAlias(path string) string {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	if s.pathAliases[path] {
		return s.aliasedPath
	}
	return path
}
