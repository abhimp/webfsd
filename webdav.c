#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <time.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "httpd.h"

/* ---------------------------------------------------------------------- */
/* growable XML buffer                                                     */

typedef struct {
    char *data;
    int   len;
    int   alloc;
} XBuf;

static int xb_init(XBuf *xb)
{
    xb->data = malloc(8192);
    if (!xb->data) return -1;
    xb->len   = 0;
    xb->alloc = 8192;
    xb->data[0] = 0;
    return 0;
}

static int xb_grow(XBuf *xb, int need)
{
    while (xb->alloc - xb->len < need) {
	char *p = realloc(xb->data, xb->alloc * 2);
	if (!p) return -1;
	xb->data   = p;
	xb->alloc *= 2;
    }
    return 0;
}

static int xb_append(XBuf *xb, const char *s)
{
    int n = strlen(s);
    if (xb_grow(xb, n + 1) < 0) return -1;
    memcpy(xb->data + xb->len, s, n + 1);
    xb->len += n;
    return 0;
}

static int xb_printf(XBuf *xb, const char *fmt, ...)
{
    va_list ap;
    int     n;

    if (xb_grow(xb, 512) < 0) return -1;
    for (;;) {
	va_start(ap, fmt);
	n = vsnprintf(xb->data + xb->len, xb->alloc - xb->len, fmt, ap);
	va_end(ap);
	if (n < xb->alloc - xb->len) {
	    xb->len += n;
	    return 0;
	}
	if (xb_grow(xb, n + 1) < 0) return -1;
    }
}

/* XML-escape a string into the buffer */
static int xb_xml(XBuf *xb, const char *s)
{
    for (; *s; s++) {
	switch (*s) {
	case '<':  if (xb_append(xb, "&lt;")   < 0) return -1; break;
	case '>':  if (xb_append(xb, "&gt;")   < 0) return -1; break;
	case '&':  if (xb_append(xb, "&amp;")  < 0) return -1; break;
	case '"':  if (xb_append(xb, "&quot;") < 0) return -1; break;
	default: {
	    char c[2] = { *s, 0 };
	    if (xb_append(xb, c) < 0) return -1;
	}
	}
    }
    return 0;
}

/* ---------------------------------------------------------------------- */
/* build full filesystem path for a request                               */

static void build_fspath(struct REQUEST *req, char *out, int outlen)
{
    if (do_chroot) {
	snprintf(out, outlen, "%s", req->path);
    } else if (virtualhosts) {
	snprintf(out, outlen, "%s/%s%s", doc_root, req->hostname, req->path);
    } else {
	snprintf(out, outlen, "%s%s", doc_root, req->path);
    }
}

/* ---------------------------------------------------------------------- */
/* add one <D:response> entry for a resource                              */

static int add_prop(XBuf *xb, const char *href, const char *rawname, struct stat *st, const char *fspath)
{
    char mtime[64];
    char cdate[32];
    int  is_dir = S_ISDIR(st->st_mode);
    const char *name;

    strftime(mtime, sizeof(mtime), RFC1123, gmtime(&st->st_mtime));
    strftime(cdate, sizeof(cdate), "%Y-%m-%dT%H:%M:%SZ", gmtime(&st->st_ctime));

    if (xb_append(xb, "<D:response>\r\n<D:href>") < 0) return -1;
    if (xb_xml(xb, href) < 0) return -1;
    if (xb_append(xb, "</D:href>\r\n"
		      "<D:propstat><D:prop>\r\n") < 0) return -1;

    name = rawname ? rawname : strrchr(href, '/');
    if (!rawname) name = (name && name[1]) ? name + 1 : href;
    if (xb_append(xb, "<D:displayname>") < 0) return -1;
    if (xb_xml(xb, name) < 0) return -1;
    if (xb_append(xb, "</D:displayname>\r\n") < 0) return -1;

    if (is_dir) {
	if (xb_append(xb, "<D:resourcetype><D:collection/></D:resourcetype>\r\n") < 0) return -1;
    } else {
	const char *mime = get_mime((char *)fspath);
	if (xb_append(xb, "<D:resourcetype/>\r\n") < 0) return -1;
	if (xb_printf(xb, "<D:getcontentlength>%" PRId64 "</D:getcontentlength>\r\n",
		       (int64_t)st->st_size) < 0) return -1;
	if (xb_printf(xb, "<D:getcontenttype>%s</D:getcontenttype>\r\n",
		       mime ? mime : "application/octet-stream") < 0) return -1;
    }

    if (xb_printf(xb, "<D:getlastmodified>%s</D:getlastmodified>\r\n", mtime) < 0) return -1;
    if (xb_printf(xb, "<D:creationdate>%s</D:creationdate>\r\n",        cdate) < 0) return -1;

    if (xb_append(xb, "</D:prop>\r\n"
		      "<D:status>HTTP/1.1 200 OK</D:status>\r\n"
		      "</D:propstat>\r\n"
		      "</D:response>\r\n") < 0) return -1;
    return 0;
}

/* ---------------------------------------------------------------------- */

static void
webdav_options(struct REQUEST *req)
{
    req->status = 200;
    req->lres = snprintf(req->hres, MAX_HEADER,
			 "HTTP/1.1 200 OK\r\n"
			 "Server: %s\r\n"
			 "Connection: %s\r\n"
			 "DAV: 1\r\n"
			 "Allow: GET, HEAD, OPTIONS, PROPFIND\r\n"
			 "Content-Length: 0\r\n",
			 server_name,
			 req->keep_alive ? "Keep-Alive" : "Close");
    req->lres += strftime(req->hres + req->lres, 80,
			  "Date: " RFC1123 "\r\n\r\n",
			  gmtime(&now));
    req->head_only = 1;
    req->state = STATE_WRITE_HEADER;
}

static void
webdav_propfind(struct REQUEST *req)
{
    char         fspath[MAX_PATH+1];
    char         child_fspath[MAX_PATH+1];
    char         child_href[MAX_PATH+1];
    struct stat  st, cst;
    XBuf         xb;
    int          urilen;

    build_fspath(req, fspath, sizeof(fspath)-1);

    if (-1 == stat(fspath, &st)) {
	mkerror(req, errno == EACCES ? 403 : 404, 1);
	return;
    }

    if (xb_init(&xb) < 0) {
	mkerror(req, 500, 1);
	return;
    }

    if (xb_append(&xb,
		  "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
		  "<D:multistatus xmlns:D=\"DAV:\">\r\n") < 0)
	goto oom;

    if (add_prop(&xb, req->uri, NULL, &st, fspath) < 0)
	goto oom;

    /* Depth 1 or infinity: list directory children */
    if (req->depth != 0 && S_ISDIR(st.st_mode)) {
	DIR           *dir;
	struct dirent *de;

	dir = opendir(fspath);
	if (dir) {
	    urilen = strlen(req->uri);
	    while ((de = readdir(dir)) != NULL) {
		if (0 == strcmp(de->d_name, ".") || 0 == strcmp(de->d_name, ".."))
		    continue;

		snprintf(child_fspath, sizeof(child_fspath)-1, "%s/%s", fspath, de->d_name);
		if (-1 == stat(child_fspath, &cst))
		    continue;

		if (urilen > 0 && req->uri[urilen-1] == '/')
		    snprintf(child_href, sizeof(child_href)-1, "%s%s",
			     req->uri, quote((unsigned char *)de->d_name, MAX_PATH));
		else
		    snprintf(child_href, sizeof(child_href)-1, "%s/%s",
			     req->uri, quote((unsigned char *)de->d_name, MAX_PATH));

		if (add_prop(&xb, child_href, de->d_name, &cst, child_fspath) < 0) {
		    closedir(dir);
		    goto oom;
		}
	    }
	    closedir(dir);
	}
    }

    if (xb_append(&xb, "</D:multistatus>\r\n") < 0)
	goto oom;

    req->body         = xb.data;
    req->lbody        = xb.len;
    req->body_malloced = 1;
    req->mime         = "application/xml; charset=\"utf-8\"";
    req->mtime[0]     = 0;
    mkheader(req, 207);
    return;

 oom:
    free(xb.data);
    mkerror(req, 500, 1);
}

/* ---------------------------------------------------------------------- */

void
webdav_request(struct REQUEST *req)
{
    /* basic auth check (mirrors parse_request) */
    if (NULL != userpass && 0 != strcmp(userpass, req->auth)) {
	mkerror(req, 401, 1);
	return;
    }

    if (0 == strcmp(req->type, "OPTIONS")) {
	webdav_options(req);
    } else if (0 == strcmp(req->type, "PROPFIND")) {
	webdav_propfind(req);
    } else {
	mkerror(req, 405, 1);
    }
}
