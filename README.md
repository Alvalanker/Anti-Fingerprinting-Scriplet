# Anti-Fingerprinting Scriptlet

A maximum-security anti-fingerprinting userscript for Brave Shields custom scriptlets, Violentmonkey, and Tampermonkey.

## Features
- Canvas fingerprint noise + strict mode
- WebGL vendor/renderer spoofing
- AudioContext fingerprint perturbation
- Navigator property normalization
- Device enumeration spoofing
- Removal of WebUSB, Bluetooth, Serial, HID, NFC, and Generic Sensor APIs
- `window.name` clearing
- WebRTC ICE candidate filtering (or full block)
- Same-origin-only `sendBeacon`
- Auto-deny Push and Notification permissions

## Installation

### Brave Shields
1. Open `brave://settings/shields`
2. Go to Custom filters / Custom scriptlets
3. Paste the contents of `anti-fp-scriptlet.user.js` (without the userscript header if Brave rejects it)
4. Save and reload tabs

### Violentmonkey / Tampermonkey
1. Install Violentmonkey or Tampermonkey
2. Create a new script
3. Paste the full contents of `anti-fp-scriptlet.user.js`
4. Save

## Configuration
Edit the `CFG` object at the top of the script to enable/disable individual protections if a site breaks.

## License
MIT
