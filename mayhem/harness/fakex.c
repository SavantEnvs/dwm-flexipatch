/*
 * fakex.c — an in-process stand-in for the X server, as seen through Xlib/Xft/Xinerama/XRender.
 *
 * dwm only ever talks to the outside world through the X connection. This file provides the
 * Xlib entry points dwm calls and answers them from a script decoded out of the fuzz input:
 *   - the screen layout (Xinerama screens),
 *   - the top-level windows that exist when dwm starts (XQueryTree / scan()),
 *   - a property store per window (XGetWindowProperty and the Xlib helpers built on it),
 *   - the event queue served by XNextEvent; the end of the input ends the event loop.
 *
 * Property reads follow Xlib's own semantics (XGetWindowProperty in libX11's GetProp.c and
 * the ICCCM helpers): format-32 data comes back as an array of `long`, an existing property
 * always gets a heap buffer of nbytes+1 (so a zero-length property is a 1-byte buffer), the
 * offset/length window and bytes_after follow the protocol, and a type mismatch returns no data.
 * That fidelity matters: dwm's property readers are exactly where malformed client data lands.
 */
#define _GNU_SOURCE /* pipe2 */
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <X11/Xlib.h>
#include <X11/Xatom.h>
#include <X11/Xutil.h>
#include <X11/Xresource.h>
#include <X11/Xproto.h>
#include <X11/Xft/Xft.h>
#include <X11/extensions/Xinerama.h>
#include <X11/extensions/Xrender.h>

#include "fakex.h"

/* ---------------------------------------------------------------- input reader */
static const uint8_t *in_data;
static size_t in_len, in_pos;

static int in_eof(void) { return in_pos >= in_len; }
static uint8_t rd8(void) { return in_pos < in_len ? in_data[in_pos++] : 0; }
static uint16_t rd16(void) { uint16_t v = rd8(); return v | (uint16_t)rd8() << 8; }
static uint32_t rd32(void) { uint32_t v = rd16(); return v | (uint32_t)rd16() << 16; }

/* ---------------------------------------------------------------- atoms */
#define MAXATOMS 512
static char *atom_names[MAXATOMS];
static int natoms; /* interned atoms live at XA_LAST_PREDEFINED+1 .. */

static Atom
pick_atom(void)
{
	unsigned int n = XA_LAST_PREDEFINED + natoms;
	return (Atom)(rd8() % n) + 1;
}

Atom
XInternAtom(Display *d, _Xconst char *name, Bool only_if_exists)
{
	(void)d;
	for (int i = 0; i < natoms; i++)
		if (!strcmp(atom_names[i], name))
			return XA_LAST_PREDEFINED + 1 + i;
	if (only_if_exists || natoms >= MAXATOMS)
		return None;
	atom_names[natoms] = strdup(name);
	return XA_LAST_PREDEFINED + 1 + natoms++;
}

static Atom
atom_named(const char *name)
{
	return XInternAtom(NULL, name, False);
}

/* ---------------------------------------------------------------- windows + properties */
typedef struct Prop {
	Atom name, type;
	int format;            /* 8, 16 or 32 */
	unsigned long nitems;  /* elements */
	unsigned char *data;   /* nitems elements of 1, 2 or 4 protocol bytes, stored as 4 */
	struct Prop *next;
} Prop;

typedef struct Win {
	Window id;
	int x, y, w, h, bw;
	int override_redirect, map_state, toplevel, destroyed;
	Prop *props;
} Win;

#define MAXWINS 256
static Win wins[MAXWINS];
static int nwins;
static Window sel_owner_atom[8], sel_owner_win[8];
static int nselowners;

#define WINBASE 0x200000
static Win *
findwin(Window id)
{
	if (id < WINBASE || id >= (Window)(WINBASE + nwins))
		return NULL;
	Win *w = &wins[id - WINBASE];
	return w->destroyed ? NULL : w;
}

static Win *
newwin(int x, int y, int w, int h, int toplevel)
{
	if (nwins >= MAXWINS)
		return NULL;
	Win *n = &wins[nwins];
	memset(n, 0, sizeof *n);
	n->id = WINBASE + nwins++;
	n->x = x; n->y = y; n->w = w; n->h = h;
	n->toplevel = toplevel;
	return n;
}

static Window
pick_window(void)
{
	uint8_t b = rd8();
	if (nwins == 0)
		return WINBASE;
	if (b == 0xff) /* the most recently created window */
		return WINBASE + nwins - 1;
	return WINBASE + b % nwins;
}

static Prop **
findprop(Win *w, Atom a)
{
	Prop **p;
	for (p = &w->props; *p; p = &(*p)->next)
		if ((*p)->name == a)
			return p;
	return p;
}

static void
delprop(Win *w, Atom a)
{
	Prop **p = findprop(w, a);
	if (*p) {
		Prop *o = *p;
		*p = o->next;
		free(o->data);
		free(o);
	}
}

/* Store nelem elements; for format 32 `src` holds longs, else raw element bytes. */
static void
storeprop(Win *w, Atom a, Atom type, int format, int mode, const unsigned char *src, unsigned long nelem)
{
	Prop **pp = findprop(w, a), *p = *pp;
	if (p && mode != PropModeReplace && (p->type != type || p->format != format))
		return; /* BadMatch */
	if (!p || mode == PropModeReplace) {
		if (!p) {
			p = calloc(1, sizeof *p);
			p->name = a;
			*pp = p;
		}
		free(p->data);
		p->data = NULL;
		p->nitems = 0;
		p->type = type;
		p->format = format;
	}
	unsigned char *nd = calloc(p->nitems + nelem + 1, 4);
	unsigned long off = (mode == PropModePrepend) ? nelem : 0;
	if (p->nitems)
		memcpy(nd + 4 * off, p->data, 4 * p->nitems);
	for (unsigned long i = 0; i < nelem; i++) {
		uint32_t v;
		if (format == 32)
			v = (uint32_t)((const long *)src)[i];
		else if (format == 16)
			v = ((const unsigned short *)src)[i];
		else
			v = src[i];
		unsigned long idx = (mode == PropModePrepend) ? i : (mode == PropModeAppend ? p->nitems + i : i);
		memcpy(nd + 4 * idx, &v, 4);
	}
	free(p->data);
	p->data = nd;
	p->nitems += nelem;
}

static void
freeall(void)
{
	for (int i = 0; i < nwins; i++) {
		Prop *p = wins[i].props, *n;
		for (; p; p = n) {
			n = p->next;
			free(p->data);
			free(p);
		}
	}
	nwins = 0;
	for (int i = 0; i < natoms; i++)
		free(atom_names[i]);
	natoms = 0;
	nselowners = 0;
}

/* ---------------------------------------------------------------- display + screens */
static Display *the_dpy;
static int initial_read;

/* XRESOURCES_PATCH builds: the RESOURCE_MANAGER string (xrdb) comes from the input, right after
 * the root properties; dwm parses it with the real libX11 Xrm functions. */
static int xrm_enabled;
static char *xrm_string;

void
fakex_xrm(void)
{
	xrm_enabled = 1;
}

char *
XResourceManagerString(Display *d)
{
	(void)d;
	return xrm_string;
}

/* load_xresources() never destroys the database it builds from that string, so each input (and
 * each xrdb keybinding) would leave one behind. Wrap libX11's XrmGetStringDatabase (looked up with
 * RTLD_NEXT, so the parse is libX11's own) to remember the database; dwm uses it only inside that
 * one load_xresources() call, so the previous one is destroyed on the next call and the last one in
 * fakex_end(). The quarks a parse interns stay: libX11's quark table is process-global with no
 * reset, so it grows by the distinct resource names seen over a run. */
static XrmDatabase xrm_db;

static void
destroy_xrm_db(void)
{
	static void (*destroy)(XrmDatabase);
	if (!xrm_db)
		return;
	if (!destroy)
		*(void **)&destroy = dlsym(RTLD_NEXT, "XrmDestroyDatabase");
	if (destroy)
		destroy(xrm_db);
	xrm_db = NULL;
}

XrmDatabase
XrmGetStringDatabase(_Xconst char *str)
{
	static XrmDatabase (*real)(_Xconst char *);
	if (!real)
		*(void **)&real = dlsym(RTLD_NEXT, "XrmGetStringDatabase");
	if (!real)
		return NULL;
	destroy_xrm_db();
	return xrm_db = real(str);
}

/* IPC_PATCH builds: dwm's run loop epolls the X connection fd and its IPC socket. The fake then
 * hands out a pipe as the connection fd, plays a local IPC client that writes
 * input-supplied messages to dwm's socket, pauses the X event stream for a few loop rounds after
 * each message so dwm's epoll loop reads it. The connection is a pipe holding one byte (readable)
 * until the input ends; then the fake hangs up — the write end is closed, epoll reports EPOLLHUP,
 * and run() returns exactly as when a real X server goes away. */
static const char *ipc_path;
static int ipc_fds[8], nipc;
static int pause_rounds, eof_paused, hung_up;
static int conn_r = -1, conn_w = -1;

void
fakex_ipc(const char *path)
{
	ipc_path = path;
}

static void
ipc_drain(void)
{
	char buf[4096];
	for (int i = 0; i < nipc; i++)
		while (read(ipc_fds[i], buf, sizeof buf) > 0)
			;
}

/* One IPC client connection per message: connect, write the input bytes, shut down the write
 * side (a client that sends one request and waits for the reply). ipc_recv_message() busy-loops
 * on EAGAIN until a header's full payload size has arrived, so a client that sent a short
 * message and kept its write side open would spin dwm forever (and this single-threaded fake
 * client with it); after the shutdown dwm reads EOF instead. The first byte is reserved. */
static void
op_ipc(void)
{
	(void)rd8();
	size_t n = rd16() % 2048;
	unsigned char *msg = malloc(n + 1);
	for (size_t i = 0; i < n; i++)
		msg[i] = rd8();
	if (!ipc_path || nipc >= 8) {
		free(msg);
		return;
	}
	struct sockaddr_un sa;
	memset(&sa, 0, sizeof sa);
	sa.sun_family = AF_UNIX;
	snprintf(sa.sun_path, sizeof sa.sun_path, "%s", ipc_path);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (fd >= 0 && connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0) {
		ipc_fds[nipc++] = fd;
		if (n)
			(void)!write(fd, msg, n);
		shutdown(fd, SHUT_WR);
	} else if (fd >= 0) {
		close(fd);
	}
	free(msg);
	pause_rounds = 3;
}
static Screen the_screen;
static Visual the_visual;
static Depth the_depth;
static XErrorHandler errhandler;

#define MAXSCREENS 4
static int nscreens;
static XineramaScreenInfo screens[MAXSCREENS];
static int sw = 1920, sh = 1080;
static int ptr_x, ptr_y;
static Time evtime;

static void
read_screens(void)
{
	nscreens = 1 + rd8() % MAXSCREENS;
	int x = 0;
	for (int i = 0; i < nscreens; i++) {
		screens[i].screen_number = i;
		screens[i].width = 320 + rd16() % 3521;
		screens[i].height = 240 + rd16() % 1921;
		/* a duplicate geometry (unique_geom path in dwm) when the low bit says so */
		screens[i].x_org = (i && (rd8() & 1)) ? screens[i - 1].x_org : x;
		screens[i].y_org = 0;
		x = screens[i].x_org + screens[i].width;
	}
	sw = x > 0 ? x : 1920;
	sh = 0;
	for (int i = 0; i < nscreens; i++)
		if (screens[i].height > sh)
			sh = screens[i].height;
}

/* SETPROP payload: atom, type, format, mode, length, data. */
static void
op_setprop(Win *w)
{
	Atom a = pick_atom(), type = pick_atom();
	uint8_t fm = rd8();
	int format = (fm & 3) == 0 ? 8 : (fm & 3) == 1 ? 16 : 32;
	int mode = (fm >> 2) % 3;
	unsigned long n = rd8();
	if (n == 255)
		n += rd16();
	long *buf = calloc(n + 1, sizeof(long));
	for (unsigned long i = 0; i < n; i++)
		buf[i] = format == 32 ? (long)rd32() : format == 16 ? rd16() : rd8();
	if (format != 32) {
		/* repack into the element width storeprop expects */
		unsigned char *raw = calloc(n + 1, 2);
		for (unsigned long i = 0; i < n; i++) {
			if (format == 16)
				((unsigned short *)raw)[i] = (unsigned short)buf[i];
			else
				raw[i] = (unsigned char)buf[i];
		}
		if (w)
			storeprop(w, a, type, format, mode, raw, n);
		free(raw);
	} else if (w) {
		storeprop(w, a, type, format, mode, (unsigned char *)buf, n);
	}
	free(buf);
}

static void
read_initial_windows(void)
{
	int n = rd8() % 8;
	for (int i = 0; i < n; i++) {
		uint8_t fl = rd8();
		Win *w = newwin(rd16() % 4000, rd16() % 3000, rd16() % 3000, rd16() % 3000, 1);
		if (!w)
			break;
		w->override_redirect = fl & 1;
		w->map_state = (fl & 2) ? IsViewable : ((fl & 4) ? IsUnmapped : IsUnviewable);
		w->bw = (fl >> 3) & 7;
		int np = rd8() % 8;
		for (int j = 0; j < np; j++)
			op_setprop(w);
	}
}

void
fakex_begin(const uint8_t *data, size_t size)
{
	in_data = data;
	in_len = size;
	in_pos = 0;
	evtime = 1000;
	pause_rounds = eof_paused = hung_up = 0;
	ptr_x = ptr_y = 0;
	errhandler = NULL;
}

void
fakex_end(void)
{
	for (int i = 0; i < nipc; i++)
		close(ipc_fds[i]);
	nipc = 0;
	free(xrm_string);
	xrm_string = NULL;
	destroy_xrm_db();
	freeall();
}

Display *
XOpenDisplay(_Xconst char *name)
{
	(void)name;
	_XPrivDisplay d = calloc(1, sizeof(*d));
	if (the_dpy) {
		/* a second connection (patch/xresources.c opens its own): same server, same state */
		memcpy(d, the_dpy, sizeof(*d));
		return (Display *)d;
	}
	read_screens();
	nwins = 0;
	Win *root = newwin(0, 0, sw, sh, 0); /* WINBASE == root */
	root->map_state = IsViewable;
	the_visual.visualid = 0x21;
	the_visual.class = TrueColor;
	the_visual.bits_per_rgb = 8;
	the_visual.map_entries = 256;
	the_visual.red_mask = 0xff0000;
	the_visual.green_mask = 0xff00;
	the_visual.blue_mask = 0xff;
	the_depth.depth = 24;
	the_depth.nvisuals = 1;
	the_depth.visuals = &the_visual;
	memset(&the_screen, 0, sizeof the_screen);
	the_screen.display = (Display *)d;
	the_screen.root = root->id;
	the_screen.width = sw;
	the_screen.height = sh;
	the_screen.mwidth = sw / 4;
	the_screen.mheight = sh / 4;
	the_screen.ndepths = 1;
	the_screen.depths = &the_depth;
	the_screen.root_depth = 24;
	the_screen.root_visual = &the_visual;
	the_screen.cmap = 0x20;
	the_screen.white_pixel = 0xffffff;
	the_screen.black_pixel = 0;
	d->fd = -1;
	if (ipc_path) {
		int p[2];
		if (pipe2(p, O_NONBLOCK | O_CLOEXEC) == 0) {
			(void)!write(p[1], "x", 1);
			conn_r = d->fd = p[0];
			conn_w = p[1];
		}
	}
	d->nscreens = 1;
	d->default_screen = 0;
	d->screens = &the_screen;
	the_dpy = (Display *)d;
	/* the root window's own properties (e.g. WM_NAME = status text) come first */
	int np = rd8() % 4;
	for (int j = 0; j < np; j++)
		op_setprop(root);
	if (xrm_enabled) {
		size_t n = rd16() % 4096;
		xrm_string = malloc(n + 1);
		for (size_t i = 0; i < n; i++)
			xrm_string[i] = (char)rd8();
		xrm_string[n] = 0;
	}
	initial_read = 0;
	return the_dpy;
}

int
XCloseDisplay(Display *d)
{
	if (d != the_dpy) {
		free(d);
		return 0;
	}
	if (conn_r >= 0)
		close(conn_r);
	if (conn_w >= 0)
		close(conn_w);
	conn_r = conn_w = -1;
	free(d);
	the_dpy = NULL;
	return 0;
}
Bool XSupportsLocale(void) { return True; }
XErrorHandler XSetErrorHandler(XErrorHandler h) { XErrorHandler o = errhandler; errhandler = h; return o; }
int XSync(Display *d, Bool b) { (void)d; (void)b; return 1; }
int XFree(void *p) { free(p); return 1; }
int XSetCloseDownMode(Display *d, int m) { (void)d; (void)m; return 1; }
int XGrabServer(Display *d) { (void)d; return 1; }
int XUngrabServer(Display *d) { (void)d; return 1; }

/* ---------------------------------------------------------------- properties */
int
XGetWindowProperty(Display *d, Window wid, Atom property, long long_offset, long long_length,
                   Bool delete, Atom req_type, Atom *actual_type, int *actual_format,
                   unsigned long *nitems, unsigned long *bytes_after, unsigned char **prop)
{
	(void)d;
	Win *w = findwin(wid);
	*prop = NULL;
	*actual_type = None;
	*actual_format = 0;
	*nitems = 0;
	*bytes_after = 0;
	if (!w)
		return BadWindow;
	Prop *p = *findprop(w, property);
	if (!p)
		return Success;
	unsigned long esz = p->format / 8;
	unsigned long total = p->nitems * esz;
	*actual_type = p->type;
	*actual_format = p->format;
	unsigned long n = 0;
	if (req_type != AnyPropertyType && req_type != p->type) {
		*bytes_after = total;
	} else {
		if (long_offset < 0 || (unsigned long)long_offset * 4 > total)
			return BadValue;
		unsigned long I = (unsigned long)long_offset * 4;
		unsigned long T = total - I;
		unsigned long L = long_length < 0 ? 0 :
			((unsigned long)long_length > T / 4 + 1 ? T : (unsigned long)long_length * 4);
		if (L > T)
			L = T;
		n = L / esz;
		*bytes_after = T - n * esz;
		I /= esz;
		size_t nbytes = p->format == 32 ? n * sizeof(long) : p->format == 16 ? n * sizeof(short) : n;
		unsigned char *out = malloc(nbytes + 1);
		for (unsigned long i = 0; i < n; i++) {
			uint32_t v;
			memcpy(&v, p->data + 4 * (I + i), 4);
			if (p->format == 32)
				((long *)out)[i] = (long)v;
			else if (p->format == 16)
				((short *)out)[i] = (short)v;
			else
				out[i] = (unsigned char)v;
		}
		out[nbytes] = 0;
		*prop = out;
		*nitems = n;
		if (delete && *bytes_after == 0)
			delprop(w, property);
		return Success;
	}
	/* type mismatch: Xlib still allocates the (empty) buffer */
	*prop = malloc(1);
	(*prop)[0] = 0;
	return Success;
}

int
XChangeProperty(Display *d, Window wid, Atom property, Atom type, int format, int mode,
                _Xconst unsigned char *data, int nelements)
{
	(void)d;
	Win *w = findwin(wid);
	if (w && nelements >= 0 && (format == 8 || format == 16 || format == 32))
		storeprop(w, property, type, format, mode, data, (unsigned long)nelements);
	return 1;
}

int
XDeleteProperty(Display *d, Window wid, Atom property)
{
	(void)d;
	Win *w = findwin(wid);
	if (w)
		delprop(w, property);
	return 1;
}

Status
XGetTextProperty(Display *d, Window w, XTextProperty *tp, Atom property)
{
	Atom type;
	int format;
	unsigned long n, after;
	unsigned char *data = NULL;
	if (XGetWindowProperty(d, w, property, 0L, 1000000L, False, AnyPropertyType,
	                       &type, &format, &n, &after, &data) == Success && type != None) {
		tp->encoding = type;
		tp->format = format;
		tp->nitems = n;
		tp->value = data;
		return True;
	}
	free(data);
	tp->encoding = None;
	tp->format = 0;
	tp->nitems = 0;
	tp->value = NULL;
	return False;
}

int
XmbTextPropertyToTextList(Display *d, const XTextProperty *tp, char ***list_return, int *count_return)
{
	(void)d;
	if (tp->format != 8) {
		*list_return = NULL;
		*count_return = 0;
		return XConverterNotFound;
	}
	unsigned long len = tp->nitems;
	int count = 1;
	for (unsigned long i = 0; i < len; i++)
		if (tp->value[i] == 0)
			count++;
	if (len && tp->value[len - 1] == 0)
		count--;
	char *buf = malloc(len + 1);
	memcpy(buf, tp->value, len);
	buf[len] = 0;
	char **list = malloc(sizeof(char *) * (count + 1));
	char *s = buf;
	for (int i = 0; i < count; i++) {
		list[i] = s;
		s += strlen(s) + 1;
	}
	list[count] = NULL;
	*list_return = list;
	*count_return = count;
	return Success;
}

int Xutf8TextListToTextProperty(Display *d, char **list, int count, XICCEncodingStyle style, XTextProperty *tp)
{
	(void)d; (void)style;
	size_t len = 0;
	for (int i = 0; i < count; i++)
		len += strlen(list[i]) + 1;
	tp->value = calloc(1, len + 1);
	unsigned char *o = tp->value;
	for (int i = 0; i < count; i++) {
		size_t l = strlen(list[i]);
		memcpy(o, list[i], l);
		o += l + 1;
	}
	tp->nitems = len ? len - 1 : 0;
	tp->encoding = atom_named("UTF8_STRING");
	tp->format = 8;
	return Success;
}

void
XSetTextProperty(Display *d, Window w, XTextProperty *tp, Atom property)
{
	XChangeProperty(d, w, property, tp->encoding, tp->format, PropModeReplace, tp->value, (int)tp->nitems);
}

void
XFreeStringList(char **list)
{
	if (list) {
		free(list[0]);
		free(list);
	}
}

static long *
getlongs(Display *d, Window w, Atom prop, Atom type, long len, unsigned long *n, int *fmt)
{
	Atom t;
	unsigned long after;
	unsigned char *data = NULL;
	if (XGetWindowProperty(d, w, prop, 0L, len, False, type, &t, fmt, n, &after, &data) != Success)
		return NULL;
	if (t != type) {
		free(data);
		return NULL;
	}
	return (long *)data;
}

XWMHints *
XGetWMHints(Display *d, Window w)
{
	unsigned long n;
	int fmt;
	long *p = getlongs(d, w, XA_WM_HINTS, XA_WM_HINTS, 9, &n, &fmt);
	if (!p)
		return NULL;
	if (fmt != 32 || n < 8) {
		free(p);
		return NULL;
	}
	XWMHints *h = calloc(1, sizeof *h);
	h->flags = p[0];
	h->input = p[1] ? True : False;
	h->initial_state = p[2];
	h->icon_pixmap = p[3];
	h->icon_window = p[4];
	h->icon_x = p[5];
	h->icon_y = p[6];
	h->icon_mask = p[7];
	h->window_group = n >= 9 ? p[8] : 0;
	free(p);
	return h;
}

int
XSetWMHints(Display *d, Window w, XWMHints *h)
{
	long v[9] = { h->flags, h->input, h->initial_state, (long)h->icon_pixmap, (long)h->icon_window,
	              h->icon_x, h->icon_y, (long)h->icon_mask, (long)h->window_group };
	return XChangeProperty(d, w, XA_WM_HINTS, XA_WM_HINTS, 32, PropModeReplace, (unsigned char *)v, 9);
}

Status
XGetWMNormalHints(Display *d, Window w, XSizeHints *h, long *supplied)
{
	unsigned long n;
	int fmt;
	long *p = getlongs(d, w, XA_WM_NORMAL_HINTS, XA_WM_SIZE_HINTS, 18, &n, &fmt);
	if (!p)
		return 0;
	if (fmt != 32 || n < 15) {
		free(p);
		return 0;
	}
	h->flags = p[0] & 0x3ff;
	h->x = p[1]; h->y = p[2]; h->width = p[3]; h->height = p[4];
	h->min_width = p[5]; h->min_height = p[6];
	h->max_width = p[7]; h->max_height = p[8];
	h->width_inc = p[9]; h->height_inc = p[10];
	h->min_aspect.x = p[11]; h->min_aspect.y = p[12];
	h->max_aspect.x = p[13]; h->max_aspect.y = p[14];
	if (n >= 18) {
		h->base_width = p[15]; h->base_height = p[16]; h->win_gravity = p[17];
		*supplied = USPosition | USSize | PAllHints | PBaseSize | PWinGravity;
	} else {
		h->flags &= ~(PBaseSize | PWinGravity);
		h->base_width = h->base_height = 0;
		h->win_gravity = 0;
		*supplied = USPosition | USSize | PAllHints;
	}
	free(p);
	return 1;
}

Status
XGetClassHint(Display *d, Window w, XClassHint *ch)
{
	Atom t;
	int fmt;
	unsigned long n, after;
	unsigned char *data = NULL;
	ch->res_name = ch->res_class = NULL;
	if (XGetWindowProperty(d, w, XA_WM_CLASS, 0L, 64L, False, XA_STRING, &t, &fmt, &n, &after, &data) != Success)
		return 0;
	if (t == XA_STRING && fmt == 8) {
		/* libX11 GetHints.c, including its handling of a missing class string */
		int len_name = (int)strlen((char *)data);
		ch->res_name = malloc(len_name + 1);
		strcpy(ch->res_name, (char *)data);
		if ((unsigned long)len_name == n)
			len_name--;
		size_t len_class = strlen((char *)data + (len_name + 1));
		ch->res_class = malloc(len_class + 1);
		strcpy(ch->res_class, (char *)(data + len_name + 1));
		free(data);
		return 1;
	}
	free(data);
	return 0;
}

int XSetClassHint(Display *d, Window w, XClassHint *ch)
{
	size_t a = strlen(ch->res_name), b = strlen(ch->res_class);
	char *buf = malloc(a + b + 2);
	memcpy(buf, ch->res_name, a + 1);
	memcpy(buf + a + 1, ch->res_class, b + 1);
	XChangeProperty(d, w, XA_WM_CLASS, XA_STRING, 8, PropModeReplace, (unsigned char *)buf, (int)(a + b + 2));
	free(buf);
	return 1;
}

Status
XGetTransientForHint(Display *d, Window w, Window *pw)
{
	unsigned long n;
	int fmt;
	long *p = getlongs(d, w, XA_WM_TRANSIENT_FOR, XA_WINDOW, 1, &n, &fmt);
	*pw = 0;
	if (!p)
		return 0;
	if (fmt == 32 && n >= 1) {
		*pw = (Window)p[0];
		free(p);
		return 1;
	}
	free(p);
	return 0;
}

Status
XGetWMProtocols(Display *d, Window w, Atom **protocols, int *count)
{
	unsigned long n;
	int fmt;
	long *p = getlongs(d, w, atom_named("WM_PROTOCOLS"), XA_ATOM, 1000000L, &n, &fmt);
	*protocols = NULL;
	*count = 0;
	if (!p)
		return 0;
	if (fmt != 32 || n == 0) {
		free(p);
		return 0;
	}
	Atom *a = malloc(n * sizeof(Atom));
	for (unsigned long i = 0; i < n; i++)
		a[i] = (Atom)p[i];
	free(p);
	*protocols = a;
	*count = (int)n;
	return 1;
}

/* ---------------------------------------------------------------- window tree */
Status
XQueryTree(Display *d, Window w, Window *root_ret, Window *parent_ret, Window **children, unsigned int *n)
{
	(void)d;
	*root_ret = WINBASE;
	*parent_ret = w == WINBASE ? None : WINBASE;
	*children = NULL;
	*n = 0;
	if (w != WINBASE)
		return findwin(w) != NULL;
	if (!initial_read) {
		/* the windows that already exist when dwm starts; read here (scan() time) so their
		 * properties can name the atoms dwm interned during setup() */
		initial_read = 1;
		read_initial_windows();
	}
	Window *c = malloc(sizeof(Window) * (nwins + 1));
	unsigned int k = 0;
	for (int i = 1; i < nwins; i++)
		if (wins[i].toplevel && !wins[i].destroyed)
			c[k++] = wins[i].id;
	if (!k) {
		free(c);
		c = NULL;
	}
	*children = c;
	*n = k;
	return 1;
}

Status
XGetWindowAttributes(Display *d, Window wid, XWindowAttributes *wa)
{
	(void)d;
	Win *w = findwin(wid);
	if (!w)
		return 0;
	memset(wa, 0, sizeof *wa);
	wa->x = w->x; wa->y = w->y; wa->width = w->w; wa->height = w->h;
	wa->border_width = w->bw;
	wa->depth = 24;
	wa->visual = &the_visual;
	wa->root = WINBASE;
	wa->class = InputOutput;
	wa->map_state = w->map_state;
	wa->override_redirect = w->override_redirect;
	wa->screen = &the_screen;
	wa->colormap = 0x20;
	return 1;
}

static Window
create_window(int x, int y, unsigned int w, unsigned int h)
{
	Win *n = newwin(x, y, (int)w, (int)h, 0);
	return n ? n->id : WINBASE + MAXWINS + 1;
}

Window
XCreateWindow(Display *d, Window parent, int x, int y, unsigned int w, unsigned int h,
              unsigned int bw, int depth, unsigned int class, Visual *v, unsigned long mask,
              XSetWindowAttributes *attrs)
{
	(void)d; (void)parent; (void)bw; (void)depth; (void)class; (void)v; (void)mask; (void)attrs;
	return create_window(x, y, w, h);
}

Window
XCreateSimpleWindow(Display *d, Window parent, int x, int y, unsigned int w, unsigned int h,
                    unsigned int bw, unsigned long border, unsigned long bg)
{
	(void)d; (void)parent; (void)bw; (void)border; (void)bg;
	return create_window(x, y, w, h);
}

int XDestroyWindow(Display *d, Window wid)
{
	(void)d;
	Win *w = findwin(wid);
	if (w && wid != WINBASE)
		w->destroyed = 1;
	return 1;
}

int XMapWindow(Display *d, Window wid) { (void)d; Win *w = findwin(wid); if (w) w->map_state = IsViewable; return 1; }
int XMapRaised(Display *d, Window wid) { return XMapWindow(d, wid); }
int XUnmapWindow(Display *d, Window wid) { (void)d; Win *w = findwin(wid); if (w) w->map_state = IsUnmapped; return 1; }
int XRaiseWindow(Display *d, Window w) { (void)d; (void)w; return 1; }

int XMoveResizeWindow(Display *d, Window wid, int x, int y, unsigned int w, unsigned int h)
{
	(void)d;
	Win *n = findwin(wid);
	if (n) { n->x = x; n->y = y; n->w = (int)w; n->h = (int)h; }
	return 1;
}
int XMoveWindow(Display *d, Window wid, int x, int y)
{
	(void)d;
	Win *n = findwin(wid);
	if (n) { n->x = x; n->y = y; }
	return 1;
}
int XConfigureWindow(Display *d, Window wid, unsigned int mask, XWindowChanges *wc)
{
	(void)d;
	Win *n = findwin(wid);
	if (!n)
		return 1;
	if (mask & CWX) n->x = wc->x;
	if (mask & CWY) n->y = wc->y;
	if (mask & CWWidth) n->w = wc->width;
	if (mask & CWHeight) n->h = wc->height;
	if (mask & CWBorderWidth) n->bw = wc->border_width;
	return 1;
}
int XReparentWindow(Display *d, Window w, Window p, int x, int y) { (void)d; (void)p; return XMoveWindow(d, w, x, y); }
int XChangeWindowAttributes(Display *d, Window w, unsigned long m, XSetWindowAttributes *a) { (void)d; (void)w; (void)m; (void)a; return 1; }
int XSetWindowBorder(Display *d, Window w, unsigned long p) { (void)d; (void)w; (void)p; return 1; }
int XSelectInput(Display *d, Window w, long m) { (void)d; (void)w; (void)m; return 1; }
int XSetInputFocus(Display *d, Window w, int r, Time t) { (void)d; (void)w; (void)r; (void)t; return 1; }
int XKillClient(Display *d, XID r) { (void)d; (void)r; return 1; }
int XAddToSaveSet(Display *d, Window w) { (void)d; (void)w; return 1; }
int XClearWindow(Display *d, Window w) { (void)d; (void)w; return 1; }
int XClearArea(Display *d, Window w, int x, int y, unsigned int a, unsigned int b, Bool e) { (void)d; (void)w; (void)x; (void)y; (void)a; (void)b; (void)e; return 1; }
int XDefineCursor(Display *d, Window w, Cursor c) { (void)d; (void)w; (void)c; return 1; }
Cursor XCreateFontCursor(Display *d, unsigned int s) { (void)d; return 0x300 + s; }
int XFreeCursor(Display *d, Cursor c) { (void)d; (void)c; return 1; }
int XWarpPointer(Display *d, Window s, Window dw, int sx, int sy, unsigned int sw_, unsigned int sh_, int dx, int dy)
{
	(void)d; (void)s; (void)dw; (void)sx; (void)sy; (void)sw_; (void)sh_;
	ptr_x = dx; ptr_y = dy;
	return 1;
}
Bool XQueryPointer(Display *d, Window w, Window *r, Window *c, int *rx, int *ry, int *wx, int *wy, unsigned int *m)
{
	(void)d; (void)w;
	*r = WINBASE; *c = None;
	*rx = *wx = ptr_x; *ry = *wy = ptr_y;
	*m = 0;
	return True;
}

Window
XGetSelectionOwner(Display *d, Atom sel)
{
	(void)d;
	for (int i = 0; i < nselowners; i++)
		if (sel_owner_atom[i] == sel)
			return sel_owner_win[i];
	return None;
}

int
XSetSelectionOwner(Display *d, Atom sel, Window owner, Time t)
{
	(void)d; (void)t;
	for (int i = 0; i < nselowners; i++)
		if (sel_owner_atom[i] == sel) {
			sel_owner_win[i] = owner;
			return 1;
		}
	if (nselowners < 8) {
		sel_owner_atom[nselowners] = sel;
		sel_owner_win[nselowners++] = owner;
	}
	return 1;
}

Status XSendEvent(Display *d, Window w, Bool p, long m, XEvent *e) { (void)d; (void)w; (void)p; (void)m; (void)e; return 1; }

/* ---------------------------------------------------------------- grabs + keyboard */
int XGrabButton(Display *d, unsigned int b, unsigned int m, Window w, Bool o, unsigned int em, int pm, int km, Window c, Cursor cu)
{ (void)d; (void)b; (void)m; (void)w; (void)o; (void)em; (void)pm; (void)km; (void)c; (void)cu; return 1; }
int XUngrabButton(Display *d, unsigned int b, unsigned int m, Window w) { (void)d; (void)b; (void)m; (void)w; return 1; }
int XGrabKey(Display *d, int k, unsigned int m, Window w, Bool o, int pm, int km) { (void)d; (void)k; (void)m; (void)w; (void)o; (void)pm; (void)km; return 1; }
int XUngrabKey(Display *d, int k, unsigned int m, Window w) { (void)d; (void)k; (void)m; (void)w; return 1; }
int XGrabPointer(Display *d, Window w, Bool o, unsigned int m, int pm, int km, Window c, Cursor cu, Time t)
{ (void)d; (void)w; (void)o; (void)m; (void)pm; (void)km; (void)c; (void)cu; (void)t; return GrabSuccess; }
int XUngrabPointer(Display *d, Time t) { (void)d; (void)t; return 1; }
int XAllowEvents(Display *d, int m, Time t) { (void)d; (void)m; (void)t; return 1; }
int XRefreshKeyboardMapping(XMappingEvent *e) { (void)e; return 1; }

/* Keycodes 8..255: printable ASCII first, then the 0xff00 function-key block. */
#define MINKC 8
#define MAXKC 255
static KeySym
kc2sym(int kc)
{
	int i = kc - MINKC;
	return i < 95 ? (KeySym)(0x20 + i) : (KeySym)(0xff00 + (i - 95));
}

int XDisplayKeycodes(Display *d, int *mn, int *mx) { (void)d; *mn = MINKC; *mx = MAXKC; return 1; }

KeySym *
XGetKeyboardMapping(Display *d, KeyCode first, int count, int *per)
{
	(void)d;
	KeySym *s = calloc(count > 0 ? count : 1, sizeof(KeySym));
	for (int i = 0; i < count; i++)
		s[i] = (first + i >= MINKC && first + i <= MAXKC) ? kc2sym(first + i) : NoSymbol;
	*per = 1;
	return s;
}

KeyCode
XKeysymToKeycode(Display *d, KeySym ks)
{
	(void)d;
	for (int kc = MINKC; kc <= MAXKC; kc++)
		if (kc2sym(kc) == ks)
			return (KeyCode)kc;
	return 0;
}

XModifierKeymap *
XGetModifierMapping(Display *d)
{
	(void)d;
	XModifierKeymap *m = malloc(sizeof *m);
	m->max_keypermod = 1;
	m->modifiermap = calloc(8, 1);
	m->modifiermap[4] = XKeysymToKeycode(d, 0xff7f); /* Num_Lock on Mod2 */
	return m;
}

int XFreeModifiermap(XModifierKeymap *m) { if (m) { free(m->modifiermap); free(m); } return 1; }

/* ---------------------------------------------------------------- drawing */
Pixmap XCreatePixmap(Display *d, Drawable dr, unsigned int w, unsigned int h, unsigned int depth) { (void)d; (void)dr; (void)w; (void)h; (void)depth; return 0x400; }
int XFreePixmap(Display *d, Pixmap p) { (void)d; (void)p; return 1; }
GC XCreateGC(Display *d, Drawable dr, unsigned long m, XGCValues *v) { (void)d; (void)dr; (void)m; (void)v; return calloc(1, 64); }
int XFreeGC(Display *d, GC gc) { (void)d; free(gc); return 1; }
int XSetForeground(Display *d, GC gc, unsigned long p) { (void)d; (void)gc; (void)p; return 1; }
int XSetLineAttributes(Display *d, GC gc, unsigned int w, int l, int c, int j) { (void)d; (void)gc; (void)w; (void)l; (void)c; (void)j; return 1; }
int XFillRectangle(Display *d, Drawable dr, GC gc, int x, int y, unsigned int w, unsigned int h) { (void)d; (void)dr; (void)gc; (void)x; (void)y; (void)w; (void)h; return 1; }
int XDrawRectangle(Display *d, Drawable dr, GC gc, int x, int y, unsigned int w, unsigned int h) { (void)d; (void)dr; (void)gc; (void)x; (void)y; (void)w; (void)h; return 1; }
int XCopyArea(Display *d, Drawable s, Drawable dd, GC gc, int sx, int sy, unsigned int w, unsigned int h, int dx, int dy)
{ (void)d; (void)s; (void)dd; (void)gc; (void)sx; (void)sy; (void)w; (void)h; (void)dx; (void)dy; return 1; }
Status XInitImage(XImage *img) { (void)img; return 1; }
int XPutImage(Display *d, Drawable dr, GC gc, XImage *img, int sx, int sy, int dx, int dy, unsigned int w, unsigned int h)
{
	(void)d; (void)dr; (void)gc; (void)sx; (void)sy; (void)dx; (void)dy;
	/* touch the pixels the server would read */
	volatile unsigned char sink = 0;
	if (img && img->data && w && h)
		for (unsigned int i = 0; i < h && i < (unsigned)img->height; i++)
			sink ^= (unsigned char)img->data[(size_t)i * img->bytes_per_line + (size_t)(w - 1) * (img->bits_per_pixel / 8)];
	(void)sink;
	return 1;
}

static XRenderPictFormat fmt_argb = { .id = 0x500, .type = PictTypeDirect, .depth = 32 };
XRenderPictFormat *XRenderFindVisualFormat(Display *d, _Xconst Visual *v) { (void)d; (void)v; return &fmt_argb; }
XRenderPictFormat *XRenderFindStandardFormat(Display *d, int f) { (void)d; (void)f; return &fmt_argb; }
Picture XRenderCreatePicture(Display *d, Drawable dr, _Xconst XRenderPictFormat *f, unsigned long m, _Xconst XRenderPictureAttributes *a) { (void)d; (void)dr; (void)f; (void)m; (void)a; return 0x600; }
void XRenderFreePicture(Display *d, Picture p) { (void)d; (void)p; }
void XRenderComposite(Display *d, int op, Picture s, Picture m, Picture dst, int sx, int sy, int mx, int my, int dx, int dy, unsigned int w, unsigned int h)
{ (void)d; (void)op; (void)s; (void)m; (void)dst; (void)sx; (void)sy; (void)mx; (void)my; (void)dx; (void)dy; (void)w; (void)h; }
void XRenderSetPictureFilter(Display *d, Picture p, _Xconst char *f, XFixed *pa, int n) { (void)d; (void)p; (void)f; (void)pa; (void)n; }
void XRenderSetPictureTransform(Display *d, Picture p, XTransform *t) { (void)d; (void)p; (void)t; }

/* ---------------------------------------------------------------- Xinerama */
Bool XineramaIsActive(Display *d) { (void)d; return nscreens > 1; }
XineramaScreenInfo *
XineramaQueryScreens(Display *d, int *n)
{
	(void)d;
	XineramaScreenInfo *s = malloc(sizeof(*s) * nscreens);
	memcpy(s, screens, sizeof(*s) * nscreens);
	*n = nscreens;
	return s;
}

/* ---------------------------------------------------------------- fontconfig + Xft */
struct _FcPattern { int fallback; };
struct _FcCharSet { int dummy; };

FcPattern *FcNameParse(const FcChar8 *name) { (void)name; return calloc(1, sizeof(FcPattern)); }
FcPattern *FcPatternDuplicate(const FcPattern *p) { FcPattern *n = calloc(1, sizeof *n); if (p) *n = *p; return n; }
void FcPatternDestroy(FcPattern *p) { free(p); }
FcBool FcPatternAddCharSet(FcPattern *p, const char *o, const FcCharSet *c) { (void)p; (void)o; (void)c; return FcTrue; }
FcBool FcPatternAddBool(FcPattern *p, const char *o, FcBool b) { (void)p; (void)o; (void)b; return FcTrue; }
FcCharSet *FcCharSetCreate(void) { return calloc(1, sizeof(FcCharSet)); }
FcBool FcCharSetAddChar(FcCharSet *c, FcChar32 u) { (void)c; (void)u; return FcTrue; }
void FcCharSetDestroy(FcCharSet *c) { free(c); }
FcBool FcConfigSubstitute(FcConfig *c, FcPattern *p, FcMatchKind k) { (void)c; (void)p; (void)k; return FcTrue; }
void FcDefaultSubstitute(FcPattern *p) { (void)p; }

static XftFont *
newfont(FcPattern *pat)
{
	XftFont *f = calloc(1, sizeof *f);
	f->ascent = 11;
	f->descent = 3;
	f->height = 14;
	f->max_advance_width = 8;
	f->pattern = pat;
	return f;
}

XftFont *XftFontOpenName(Display *d, int s, _Xconst char *name) { (void)d; (void)s; (void)name; return newfont(calloc(1, sizeof(FcPattern))); }
XftFont *XftFontOpenPattern(Display *d, FcPattern *p) { (void)d; return newfont(p); }
void XftFontClose(Display *d, XftFont *f) { (void)d; if (f) { free(f->pattern); free(f); } }

FcPattern *
XftFontMatch(Display *d, int s, _Xconst FcPattern *p, FcResult *r)
{
	(void)d; (void)s; (void)p;
	FcPattern *m = calloc(1, sizeof *m);
	m->fallback = 1;
	*r = FcResultMatch;
	return m;
}

/* The configured font covers Latin; any fallback font dwm asks fontconfig for covers the rest.
 * (A fallback that always matches keeps drw.c's process-wide "nomatches" cache empty, so no
 * state carries from one input to the next.) */
FcBool
XftCharExists(Display *d, XftFont *f, FcChar32 ucs4)
{
	(void)d;
	return (f->pattern && ((FcPattern *)f->pattern)->fallback) || ucs4 < 0x250;
}

void
XftTextExtentsUtf8(Display *d, XftFont *f, _Xconst FcChar8 *s, int len, XGlyphInfo *ext)
{
	(void)d;
	memset(ext, 0, sizeof *ext);
	volatile unsigned char sink = 0;
	for (int i = 0; i < len; i++)
		sink ^= s[i];
	(void)sink;
	ext->width = (unsigned short)(len * 7);
	ext->height = (unsigned short)f->height;
	ext->xOff = (short)(len * 7);
}

XftDraw *XftDrawCreate(Display *d, Drawable dr, Visual *v, Colormap c) { (void)d; (void)dr; (void)v; (void)c; return calloc(1, 64); }
void XftDrawDestroy(XftDraw *dr) { free(dr); }
void XftDrawStringUtf8(XftDraw *dr, _Xconst XftColor *c, XftFont *f, int x, int y, _Xconst FcChar8 *s, int len)
{
	(void)dr; (void)c; (void)f; (void)x; (void)y;
	volatile unsigned char sink = 0;
	for (int i = 0; i < len; i++)
		sink ^= s[i];
	(void)sink;
}

Bool
XftColorAllocName(Display *d, _Xconst Visual *v, Colormap cm, _Xconst char *name, XftColor *res)
{
	(void)d; (void)v; (void)cm;
	unsigned int r, g, b;
	if (!name || name[0] != '#' || strlen(name) != 7 || sscanf(name + 1, "%2x%2x%2x", &r, &g, &b) != 3)
		return False;
	res->color.red = (unsigned short)(r * 257);
	res->color.green = (unsigned short)(g * 257);
	res->color.blue = (unsigned short)(b * 257);
	res->color.alpha = 0xffff;
	res->pixel = (r << 16) | (g << 8) | b;
	return True;
}
void XftColorFree(Display *d, Visual *v, Colormap c, XftColor *col) { (void)d; (void)v; (void)c; (void)col; }

/* ---------------------------------------------------------------- events */
/* xany.window aliases the first window field of each event (event/parent for the
 * SubstructureRedirect/Notify events), so those events also set their .window below. */
static void
fill_common(XEvent *ev, int type, Window w)
{
	memset(ev, 0, sizeof *ev);
	ev->type = type;
	ev->xany.display = the_dpy;
	ev->xany.window = w;
	ev->xany.serial = evtime;
}

#ifdef FAKEX_TRACE
/* Functional-test build only: at the end of the script print what dwm did to the windows. */
static void
dump_state(void)
{
	Atom names[] = { atom_named("_NET_ACTIVE_WINDOW"), atom_named("_NET_CLIENT_LIST"), XA_WM_NAME };
	printf("screens %d %dx%d\n", nscreens, sw, sh);
	for (int i = 0; i < nwins; i++) {
		Win *w = &wins[i];
		if (!w->toplevel || w->destroyed)
			continue;
		Prop *ws = *findprop(w, atom_named("WM_STATE"));
		long st = -1;
		if (ws && ws->nitems) {
			uint32_t v;
			memcpy(&v, ws->data, 4);
			st = v;
		}
		printf("win %d geom %d,%d %dx%d bw %d mapped %d wmstate %ld\n", i, w->x, w->y, w->w, w->h,
		       w->bw, w->map_state == IsViewable, st);
	}
	for (size_t k = 0; k < sizeof names / sizeof names[0]; k++) {
		Prop *p = *findprop(&wins[0], names[k]);
		printf("root %s:", k == 0 ? "active" : k == 1 ? "clients" : "name");
		for (unsigned long j = 0; p && j < p->nitems; j++) {
			uint32_t v;
			memcpy(&v, p->data + 4 * j, 4);
			if (p->format == 8)
				printf("%c", (char)v);
			else
				printf(" %d", v >= WINBASE ? (int)(v - WINBASE) : -(int)v);
		}
		printf("\n");
	}
	fflush(stdout);
}
#endif

/* Decode ops until one yields an event. Returns 0 with *ev filled, or 1 at end of input. */
static int
next_event(XEvent *ev)
{
	while (!in_eof()) {
		uint8_t op = rd8() % 19;
		Window w;
		evtime += 20;
		switch (op) {
		case 0: { /* a new top-level client window */
			uint8_t fl = rd8();
			Win *n = newwin(rd16() % 4000, rd16() % 3000, rd16() % 3000, rd16() % 3000, 1);
			if (n) {
				n->override_redirect = fl & 1;
				n->bw = (fl >> 1) & 7;
			}
			continue;
		}
		case 1: /* set a property, as another client would */
			w = pick_window();
			op_setprop(findwin(w));
			continue;
		case 2: {
			w = pick_window();
			Atom a = pick_atom();
			Win *n = findwin(w);
			if (n)
				delprop(n, a);
			continue;
		}
		case 3:
			w = pick_window();
			fill_common(ev, MapRequest, w);
			ev->xmaprequest.parent = WINBASE;
			ev->xmaprequest.window = w;
			return 0;
		case 4:
			w = pick_window();
			fill_common(ev, ConfigureRequest, w);
			ev->xconfigurerequest.parent = WINBASE;
			ev->xconfigurerequest.window = w;
			ev->xconfigurerequest.value_mask = rd8();
			ev->xconfigurerequest.x = (int16_t)rd16();
			ev->xconfigurerequest.y = (int16_t)rd16();
			ev->xconfigurerequest.width = rd16();
			ev->xconfigurerequest.height = rd16();
			ev->xconfigurerequest.border_width = rd8();
			ev->xconfigurerequest.above = pick_window();
			ev->xconfigurerequest.detail = rd8() % 5;
			return 0;
		case 5:
			w = pick_window();
			fill_common(ev, ClientMessage, w);
			ev->xclient.message_type = pick_atom();
			ev->xclient.format = 32;
			for (int i = 0; i < 5; i++) {
				uint8_t s = rd8();
				ev->xclient.data.l[i] = (s & 0x80) ? (long)pick_atom() : (s & 0x40) ? (long)pick_window() : (long)(s & 0x3f);
			}
			return 0;
		case 6:
			w = pick_window();
			fill_common(ev, PropertyNotify, w);
			ev->xproperty.atom = pick_atom();
			ev->xproperty.state = rd8() & 1 ? PropertyDelete : PropertyNewValue;
			ev->xproperty.time = evtime;
			return 0;
		case 7:
			w = pick_window();
			fill_common(ev, UnmapNotify, w);
			ev->xunmap.event = WINBASE;
			ev->xunmap.window = w;
			ev->xany.send_event = rd8() & 1;
			return 0;
		case 8:
			w = pick_window();
			fill_common(ev, DestroyNotify, w);
			ev->xdestroywindow.event = WINBASE;
			ev->xdestroywindow.window = w;
			if (rd8() & 1)
				XDestroyWindow(the_dpy, w);
			return 0;
		case 9:
			w = pick_window();
			fill_common(ev, EnterNotify, w);
			ev->xcrossing.mode = rd8() % 3;
			ev->xcrossing.detail = rd8() % 5;
			ev->xcrossing.root = WINBASE;
			return 0;
		case 10:
			w = pick_window();
			fill_common(ev, FocusIn, w);
			return 0;
		case 11:
			w = pick_window();
			fill_common(ev, Expose, w);
			ev->xexpose.count = rd8() & 1;
			return 0;
		case 12:
		case 13: {
			w = pick_window();
			fill_common(ev, op == 12 ? ButtonPress : ButtonRelease, w);
			ev->xbutton.button = 1 + rd8() % 5;
			ev->xbutton.state = rd8();
			ev->xbutton.x = rd16() % 4000;
			ev->xbutton.y = rd16() % 3000;
			ev->xbutton.x_root = ev->xbutton.x;
			ev->xbutton.y_root = ev->xbutton.y;
			ev->xbutton.root = WINBASE;
			ev->xbutton.time = evtime;
			ptr_x = ev->xbutton.x_root;
			ptr_y = ev->xbutton.y_root;
			return 0;
		}
		case 14:
			fill_common(ev, MotionNotify, WINBASE);
			ev->xmotion.x_root = ptr_x = rd16() % 4000;
			ev->xmotion.y_root = ptr_y = rd16() % 3000;
			ev->xmotion.time = evtime;
			return 0;
		case 15:
			w = pick_window();
			fill_common(ev, KeyPress, w);
			ev->xkey.keycode = MINKC + rd8() % (MAXKC - MINKC + 1);
			ev->xkey.state = rd8();
			ev->xkey.root = WINBASE;
			return 0;
		case 16:
			fill_common(ev, MappingNotify, WINBASE);
			ev->xmapping.request = rd8() % 3;
			return 0;
		case 17: /* the screen layout changes */
			read_screens();
			the_screen.width = sw;
			the_screen.height = sh;
			fill_common(ev, ConfigureNotify, WINBASE);
			ev->xconfigure.width = sw;
			ev->xconfigure.height = sh;
			return 0;
		case 18: /* a message from a local IPC client (IPC_PATCH builds; ignored otherwise) */
			op_ipc();
			if (!ipc_path)
				continue;
			fill_common(ev, 0, WINBASE); /* no handler for type 0: lets the loop go back to epoll */
			return 0;
		}
	}
#ifdef FAKEX_TRACE
	dump_state();
#endif
	return 1;
}

int
XNextEvent(Display *d, XEvent *ev)
{
	(void)d;
	return next_event(ev);
}

int
XPending(Display *d)
{
	(void)d;
	if (!ipc_path)
		return !in_eof();
	ipc_drain();
	if (pause_rounds > 0) {
		pause_rounds--;
		return 0;
	}
	if (!in_eof())
		return 1;
	if (!eof_paused) { /* let dwm read what the IPC clients sent last */
		eof_paused = 1;
		pause_rounds = 3;
		return 0;
	}
	if (!hung_up) {
		char c;
		hung_up = 1;
#ifdef FAKEX_TRACE
		dump_state();
#endif
		while (read(conn_r, &c, 1) > 0)
			;
		close(conn_w);
		conn_w = -1;
	}
	return 0;
}

Bool
XCheckMaskEvent(Display *d, long mask, XEvent *ev)
{
	(void)d; (void)mask; (void)ev;
	return False;
}

/* movemouse/resizemouse loop until ButtonRelease: serve pointer motion from the input,
 * and a release once the input says so (or runs out). */
int
XMaskEvent(Display *d, long mask, XEvent *ev)
{
	(void)d; (void)mask;
	evtime += 20;
	if (in_eof() || (rd8() & 3) == 0) {
		fill_common(ev, ButtonRelease, WINBASE);
		ev->xbutton.time = evtime;
		return 0;
	}
	fill_common(ev, MotionNotify, WINBASE);
	ev->xmotion.x_root = ptr_x = rd16() % 4000;
	ev->xmotion.y_root = ptr_y = rd16() % 3000;
	ev->xmotion.time = evtime;
	return 0;
}

/* dwm runs external commands (dmenu, terminals) with fork+exec on some key/button bindings;
 * there is nothing to run here, so the fork fails the way it would under a process limit. */
pid_t
fork(void)
{
	errno = EAGAIN;
	return -1;
}
