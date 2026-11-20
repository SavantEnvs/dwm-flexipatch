#!/usr/bin/env python3
"""Write the functional-test scripts in mayhem/tests/*.bin (fakex.c input format).

Committed for reference/regeneration only: test.sh replays the committed .bin files and diffs
dwm's resulting window layout against the committed .out goldens.
"""
import struct, sys, os

XA_STRING, XA_WM_NAME, XA_WM_CLASS, XA_WM_NORMAL_HINTS, XA_WM_SIZE_HINTS, XA_WM_TRANSIENT_FOR, XA_WINDOW = 31, 39, 67, 40, 41, 68, 33
MOD1, SHIFT = 0x08, 0x01

def u16(v): return struct.pack('<H', v)
def u32(v): return struct.pack('<I', v & 0xffffffff)
def atom(a): return bytes([a - 1])          # pick_atom: b % (68+natoms) + 1
def screens(*geoms):
    b = bytes([len(geoms) - 1])
    for i, (w, h) in enumerate(geoms):
        b += u16(w - 320) + u16(h - 240)
        if i: b += b'\x00'
    return b
def prop8(a, t, s):
    s = s.encode() if isinstance(s, str) else s
    return atom(a) + atom(t) + b'\x00' + bytes([len(s)]) + s
def prop32(a, t, vals):
    return atom(a) + atom(t) + b'\x02' + bytes([len(vals)]) + b''.join(u32(v) for v in vals)
def window(viewable, x, y, w, h, props):
    fl = 2 if viewable else 4
    return bytes([fl]) + u16(x) + u16(y) + u16(w) + u16(h) + bytes([len(props)]) + b''.join(props)
def key(sym, state, win=0):
    i = sym - 0x20 if sym < 0x7f else 95 + (sym - 0xff00)
    return bytes([15, win, i, state])
def maprequest(win): return bytes([3, win])
def newwin(x, y, w, h): return bytes([0, 0]) + u16(x) + u16(y) + u16(w) + u16(h)
def setprop(win, p): return bytes([1, win]) + p
def propnotify(win, a): return bytes([6, win]) + atom(a) + b'\x00'

def head(scr, rootprops, wins):
    return scr + bytes([len(rootprops)]) + b''.join(rootprops) + bytes([len(wins)]) + b''.join(wins)

cls = lambda n, c: prop8(XA_WM_CLASS, XA_STRING, n + '\0' + c + '\0')
S = {}
# 1: three existing windows are tiled master/stack on one 1920x1080 screen; status from root WM_NAME
S['tile3'] = head(screens((1920, 1080)), [prop8(XA_WM_NAME, XA_STRING, 'hello status')],
                  [window(True, 0, 0, 300, 200, [cls('xterm', 'XTerm')]),
                   window(True, 10, 10, 400, 300, [cls('st', 'St')]),
                   window(True, 20, 20, 500, 400, [])])
# 2: monocle (Mod+m), then floating (Mod+f), then back to tile (Mod+t) with a zoom (Mod+Return)
S['layouts'] = S['tile3'] + key(ord('m'), MOD1) + key(ord('f'), MOD1) + key(ord('t'), MOD1) + key(0xff0d, MOD1)
# 3: Gimp is floating per the default rules; Firefox goes to tag 9 (unmapped on tag 1)
S['rules'] = head(screens((1920, 1080)), [],
                  [window(True, 100, 100, 640, 480, [cls('gimp', 'Gimp')]),
                   window(True, 0, 0, 800, 600, [cls('Navigator', 'Firefox')]),
                   window(True, 0, 0, 800, 600, [cls('a', 'b')])])
# 4: two monitors; a client mapped later; status changed by a PropertyNotify on the root
S['twomon'] = (head(screens((1280, 1024), (1024, 768)), [prop8(XA_WM_NAME, XA_STRING, 'one')],
                    [window(True, 0, 0, 300, 300, [])])
               + newwin(5, 5, 200, 150) + maprequest(0xff)
               + setprop(0, prop8(XA_WM_NAME, XA_STRING, 'two')) + propnotify(0, XA_WM_NAME)
               + key(ord('.'), MOD1) + key(0xff0d, MOD1))
# 5: size hints with a fixed size make the window float at its hinted size
S['hints'] = head(screens((1920, 1080)), [],
                  [window(True, 50, 60, 333, 222, [prop32(XA_WM_NORMAL_HINTS, XA_WM_SIZE_HINTS,
                       [0x30, 0, 0, 0, 0, 333, 222, 333, 222, 0, 0, 0, 0, 0, 0, 0, 0, 0])]),
                   window(True, 0, 0, 100, 100, [])])

# IPC seeds (only meaningful for the IPC_PATCH target; other builds skip op 18)
def ipcmsg(t, payload, sel=0):
    m = b'DWM-IPC' + struct.pack('<IB', len(payload), t) + payload
    return bytes([18, sel]) + u16(len(m)) + m
IPC = {}
base = S['tile3']
IPC['ipc_get'] = base + ipcmsg(1, b'') + ipcmsg(2, b'', 1) + ipcmsg(3, b'', 1)
IPC['ipc_cmd'] = base + ipcmsg(0, b'{"command":"view","args":[4]}') + ipcmsg(0, b'{"command":"setlayoutsafe","args":[1]}', 1) \
    + ipcmsg(0, b'{"command":"setmfact","args":[0.3]}', 1) + ipcmsg(0, b'{"command":"focusstack","args":[1]}', 1)
IPC['ipc_sub'] = base + ipcmsg(5, b'{"event":"tag_change_event","action":"subscribe"}') \
    + ipcmsg(5, b'{"event":"client_focus_change_event","action":"subscribe"}', 1) \
    + key(ord('j'), MOD1) + ipcmsg(4, b'{"client_window_id":2097155}', 1)

# X resources seeds (only for the XRESOURCES_PATCH target: its header carries an xrdb string
# after the root properties)
def xrmhead(xrm, wins):
    x = xrm.encode()
    return screens((1920, 1080)) + b'\x00' + u16(len(x)) + x + bytes([len(wins)]) + b''.join(wins)
XRM = {}
w3 = [window(True, 0, 0, 300, 200, [cls('xterm', 'XTerm')]), window(True, 0, 0, 300, 200, []),
      window(True, 0, 0, 300, 200, [])]
XRM['xrm_basic'] = xrmhead('dwm.normfgcolor: #ff0000\ndwm.selbgcolor: #00ff00\ndwm.borderpx: 3\n'
                           'dwm.mfact: 0.7\ndwm.nmaster: 2\ndwm.snap: 10\n', w3)
XRM['xrm_wild'] = xrmhead('*normbgcolor:\t#123456\n! comment\ndwm*gappih: 5\n#include "x"\n'
                          'dwm.topbar: 0\ndwm.showbar: 1\ndwm.mfact:  abc\n', w3) + key(ord('t'), MOD1)

out = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
if len(sys.argv) > 2 and sys.argv[2] == 'ipc':
    S = IPC
if len(sys.argv) > 2 and sys.argv[2] == 'xrm':
    S = XRM
for name, data in S.items():
    with open(os.path.join(out, name + '.bin'), 'wb') as f:
        f.write(data)
