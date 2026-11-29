// ==UserScript==
// @name         Anti-Fingerprinting Scriptlet
// @namespace    local
// @version      2.0
// @match        *://*/*
// @grant        none
// ==/UserScript==

(() => {
  'use strict';
  /* ================================================================
     MAXIMUM-SECURITY ANTI-FINGERPRINTING SCRIPTLET (augmented v2)
     For Brave Shields custom scriptlets.
     Covers: Canvas, WebGL, AudioContext, Navigator, Sensors,
     WebUSB/BT/HID, window.name, WebRTC, Beacons, Push/Notifications.
     Toggle anything off in CFG if a site you need breaks.
     ================================================================ */

  const CFG = {
    canvasNoise: true,        // add invisible noise to canvas readouts (per-read randomization)
    canvasStrict: true,       // block toDataURL/toBlob with non-image mime args (your original logic)
    webglSpoof: true,         // hide real GPU vendor/renderer strings
    audioNoise: true,         // perturb OfflineAudioContext fingerprint reads slightly
    navigatorSpoof: true,     // normalize hardwareConcurrency / deviceMemory / plugins
    devicesSpoof: true,       // minimize enumerateDevices output (labels + ids)
    denyHardwareAPIs: true,   // delete WebUSB / Bluetooth / Serial / HID / NFC
    denySensors: true,        // delete Generic Sensor API constructors
    clearWindowName: true,    // stop cross-navigation tracking via window.name
    webrtcPolicy: 'filter',   // 'filter' (scrub host IPs) | 'block' (breaks calls) | 'allow'
    beaconBlock: true,        // only allow same-origin navigator.sendBeacon
    denyPush: true,           // auto-reject push subscriptions
    denyNotifications: true,  // auto-deny Notification permission requests
    spoofNativeLook: true     // make wrapped functions look native to naive detection
  };

  const NATIVE_STR = 'function () { [native code] }';
  const define = (obj, key, value) => {
    try { Object.defineProperty(obj, key, { value, configurable: true, writable: true }); } catch (e) {}
  };
  const wrap = (obj, key, wrapper) => {
    try {
      const orig = obj[key];
      if (typeof orig !== 'function') return null;
      const fn = wrapper(orig);
      define(obj, key, fn);
      if (CFG.spoofNativeLook) { try { fn.toString = () => NATIVE_STR; } catch (e) {} }
      return fn;
    } catch (e) { return null; }
  };

  /* ================= 1. CANVAS ================= */
  const applyCanvasNoise = (canvas) => {
    try {
      const ctx = canvas.getContext && canvas.getContext('2d');
      if (!ctx || !canvas.width || !canvas.height) return;
      const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const d = img.data;
      for (let i = 0; i < d.length; i += 4) {
        if (Math.random() < 0.02) d[i] = Math.max(0, Math.min(255, d[i] + (Math.random() < 0.5 ? -1 : 1)));
      }
      ctx.putImageData(img, 0, 0);
    } catch (e) {}
  };
  if (CFG.canvasNoise || CFG.canvasStrict) {
    wrap(HTMLCanvasElement.prototype, 'toDataURL', (orig) => function (...args) {
      if (CFG.canvasStrict && args.length && typeof args[0] === 'string' && !args[0].startsWith('image/')) return '';
      if (CFG.canvasNoise) applyCanvasNoise(this);
      return orig.apply(this, args);
    });
    wrap(HTMLCanvasElement.prototype, 'toBlob', (orig) => function (...args) {
      if (CFG.canvasStrict && args.length && typeof args[0] === 'string' && !args[0].startsWith('image/')) return null;
      if (CFG.canvasNoise) applyCanvasNoise(this);
      return orig.apply(this, args);
    });
    if (typeof OffscreenCanvas !== 'undefined') {
      wrap(OffscreenCanvas.prototype, 'convertToBlob', (orig) => function (...args) {
        if (CFG.canvasNoise) applyCanvasNoise(this);
        return orig.apply(this, args);
      });
    }
    if (CFG.canvasNoise) {
      wrap(CanvasRenderingContext2D.prototype, 'getImageData', (orig) => function (...args) {
        const img = orig.apply(this, args);
        try {
          const d = img.data;
          for (let i = 0; i < d.length; i += 97) d[i] = Math.max(0, Math.min(255, d[i] + (Math.random() < 0.5 ? -1 : 1)));
        } catch (e) {}
        return img;
      });
    }
  }

  /* ================= 2. WEBGL (GPU fingerprint) ================= */
  if (CFG.webglSpoof) {
    const GL_SPOOFS = {
      UNMASKED_VENDOR_WEBGL: 'Google Inc. (Generic)',
      UNMASKED_RENDERER_WEBGL: 'ANGLE (Generic, OpenGL ES 3.0)'
    };
    const spoofGL = (proto) => {
      if (typeof proto === 'undefined') return;
      wrap(proto, 'getParameter', (orig) => function (param) {
        if (Object.prototype.hasOwnProperty.call(GL_SPOOFS, param)) return GL_SPOOFS[param];
        return orig.call(this, param);
      });
      wrap(proto, 'getExtension', (orig) => function (name) {
        if (name === 'WEBGL_debug_renderer_info') return null; // hides UNMASKED_* source
        return orig.call(this, name);
      });
    };
    spoofGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype);
    spoofGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype);
    try { delete WebGLRenderingContext.prototype.getSupportedExtensions; } catch (e) {}
  }

  /* ================= 3. AUDIO (OfflineAudioContext fingerprint) ================= */
  if (CFG.audioNoise && typeof AudioBuffer !== 'undefined') {
    const perturb = (buf) => {
      try { for (let i = 0; i < buf.length; i += 131) buf[i] += (Math.random() - 0.5) * 1e-7; } catch (e) {}
      return buf;
    };
    wrap(AudioBuffer.prototype, 'getChannelData', (orig) => function (ch) { return perturb(orig.call(this, ch)); });
    wrap(AudioBuffer.prototype, 'copyFromChannel', (orig) => function (dest, ch, start) {
      const r = orig.call(this, dest, ch, start);
      try { for (let i = 0; i < dest.length; i += 131) dest[i] += (Math.random() - 0.5) * 1e-7; } catch (e) {}
      return r;
    });
  }

  /* ================= 4. NAVIGATOR ================= */
  if (CFG.navigatorSpoof) {
    define(Navigator.prototype, 'hardwareConcurrency', 8);   // common value, low entropy
    define(Navigator.prototype, 'deviceMemory', 8);
    try { Object.defineProperty(Navigator.prototype, 'plugins', { get: () => Object.freeze([]), configurable: true }); } catch (e) {}
    try { Object.defineProperty(Navigator.prototype, 'mimeTypes', { get: () => Object.freeze([]), configurable: true }); } catch (e) {}
  }

  /* ================= 5. DEVICE ENUMERATION ================= */
  if (CFG.devicesSpoof && typeof MediaDevices !== 'undefined') {
    wrap(MediaDevices.prototype, 'enumerateDevices', (orig) => () =>
      Promise.resolve([
        { kind: 'audioinput',  label: '', deviceId: 'default', groupId: '' },
        { kind: 'audiooutput', label: '', deviceId: 'default', groupId: '' },
        { kind: 'videoinput',  label: '', deviceId: 'default', groupId: '' }
      ]));
  }

  /* ================= 6. HARDWARE ATTACK-SURFACE APIs ================= */
  if (CFG.denyHardwareAPIs) {
    ['bluetooth', 'usb', 'serial', 'hid', 'nfc'].forEach((k) => {
      try { delete Navigator.prototype[k]; } catch (e) {}
      try { delete window['navigator'][k]; } catch (e) {}
    });
  }

  /* ================= 7. GENERIC SENSORS ================= */
  if (CFG.denySensors) {
    ['AmbientLightSensor', 'Accelerometer', 'Gyroscope', 'Magnetometer',
     'LinearAccelerationSensor', 'AbsoluteOrientationSensor',
     'RelativeOrientationSensor', 'GravitySensor'].forEach((k) => {
      try { delete window[k]; } catch (e) {}
    });
  }

  /* ================= 8. window.name (cross-navigation tracker) ================= */
  if (CFG.clearWindowName) {
    try {
      let _n = '';
      Object.defineProperty(window, 'name', { get: () => _n, set: (v) => { _n = String(v); }, configurable: true });
    } catch (e) {}
  }

  /* ================= 9. WEBRTC IP LEAK ================= */
  if (CFG.webrtcPolicy === 'block') {
    try {
      const Blocked = function () { throw new DOMException('WebRTC disabled by scriptlet', 'NotSupportedError'); };
      define(window, 'RTCPeerConnection', Blocked);
      define(window, 'webkitRTCPeerConnection', Blocked);
    } catch (e) {}
  } else if (CFG.webrtcPolicy === 'filter') {
    // Scrub private/host IPs from emitted ICE candidates; keep mDNS (.local) ones
    try {
      const scrub = (desc) => {
        if (desc && desc.sdp && typeof desc.sdp === 'string') {
          desc.sdp = desc.sdp.split('\n')
            .map((l) => {
              if (l.startsWith('a=candidate') && l.indexOf('.local') === -1 &&
                  (/\d+\.\d+\.\d+\.\d+/.test(l) || l.indexOf('[') !== -1)) {
                return null;
              }
              return l;
            }).filter(Boolean).join('\n');
        }
        return desc;
      };
      [window.RTCPeerConnection, window.webkitRTCPeerConnection].forEach((PC) => {
        if (!PC) return;
        wrap(PC.prototype, 'setLocalDescription', (orig) => function (desc) { return orig.call(this, scrub(desc)); });
      });
    } catch (e) {}
  }

  /* ================= 10. BEACONS (exfil channel) ================= */
  if (CFG.beaconBlock) {
    wrap(Navigator.prototype, 'sendBeacon', (orig) => function (url, data) {
      try {
        const u = new URL(url, location.href);
        if (u.origin !== location.origin) return false;
      } catch (e) { return false; }
      return orig.call(this, url, data);
    });
  }

  /* ================= 11. PUSH + NOTIFICATIONS ================= */
  if (CFG.denyPush && typeof PushManager !== 'undefined') {
    wrap(PushManager.prototype, 'subscribe', () => () =>
      Promise.reject(new DOMException('denied', 'NotAllowedError')));
  }
  if (CFG.denyNotifications && typeof Notification !== 'undefined') {
    try {
      define(Notification, 'permission', 'denied');
      define(Notification, 'requestPermission', () => Promise.resolve('denied'));
    } catch (e) {}
  }
})();
