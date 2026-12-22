// Terminal output sanitization for untrusted server-supplied strings.
// Strips ANSI escape sequences (CSI, OSC, 2-byte ESC), C0/C1 control
// characters, and Unicode bidirectional override/isolate characters so a
// hostile server cannot clear the screen, forge status lines, or spoof text
// direction in human-readable CLI output. JSON output is never altered.

// CSI: ESC [ ... final byte; OSC: ESC ] ... BEL or ST; 2-byte ESC sequences.
const ANSI_RE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;
// Remaining C0/C1 control chars (including raw ESC, CR, LF, NUL, DEL).
const CTRL_RE = /[\x00-\x1f\x7f-\x9f]/g;
// Unicode directional formatting / bidi override & isolate code points.
const BIDI_RE = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

export function sanitizeTerminal(value) {
  if (value == null) return "";
  return String(value)
    .replace(ANSI_RE, "")
    .replace(BIDI_RE, "")
    .replace(CTRL_RE, " ");
}
