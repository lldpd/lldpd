/* -*- mode: c; c-file-style: "openbsd" -*- */
/*
 * Copyright (c) 2010 Andreas Hofmeister <andi@collax.com>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__clang__)
#  pragma clang diagnostic push
#  pragma clang diagnostic ignored "-Wdocumentation"
#endif
#include <libxml/encoding.h>
#include <libxml/xmlwriter.h>
#if defined(__clang__)
#  pragma clang diagnostic pop
#endif

#include "writer.h"
#include "../compat/compat.h"
#include "../log.h"

struct xml_writer_private {
	FILE *fh;
	ssize_t depth;
	xmlTextWriterPtr xw;
	xmlDocPtr doc;
	int tty;
};

static void
xml_new_writer(struct xml_writer_private *priv)
{
	priv->xw = xmlNewTextWriterDoc(&(priv->doc), 0);
	if (!priv->xw) fatalx("lldpctl", "cannot create xml writer");

	xmlTextWriterSetIndent(priv->xw, 4);

	if (xmlTextWriterStartDocument(priv->xw, NULL, "UTF-8", NULL) < 0)
		fatalx("lldpctl", "cannot start xml document");
}

/**
 * Make a string suitable for inclusion in an XML document.
 *
 * Neighbors can send arbitrary bytes. libxml2 may discard the whole document if
 * one of the strings is not valid UTF-8. As for JSON, replace invalid bytes with
 * U+FFFD. Do the same for characters not allowed in XML 1.0.
 *
 * @return A newly allocated string or NULL if @p s is NULL.
 */
static char *
xml_escape(const char *s, int tty)
{
	static const char replacement[] = "\xef\xbf\xbd";
	char *escaped, *result, *d;
	const char *p;
	size_t len;

	if (s == NULL) return NULL;
	escaped = tty ? ctrl_escape(s) : NULL;
	p = escaped ? escaped : s;
	if ((result = d = malloc(strlen(p) * 3 + 1)) == NULL) fatal(NULL, NULL);
	while (*p != '\0') {
		unsigned char c = *p;
		len = utf8_validate_cz(p);
		if (len == 0 || (c < 0x20 && c != '\t' && c != '\n' && c != '\r') ||
		    !strncmp(p, "\xef\xbf\xbe", 3) || !strncmp(p, "\xef\xbf\xbf", 3)) {
			memcpy(d, replacement, 3);
			d += 3;
			p += len ? len : 1;
		} else {
			memcpy(d, p, len);
			d += len;
			p += len;
		}
	}
	*d = '\0';
	free(escaped);
	return result;
}

static void
xml_start(struct writer *w, const char *tag, const char *descr)
{
	struct xml_writer_private *p = w->priv;

	if (p->depth == 0) xml_new_writer(p);

	if (xmlTextWriterStartElement(p->xw, BAD_CAST tag) < 0)
		log_warnx("lldpctl", "cannot start '%s' element", tag);

	if (descr && (strlen(descr) > 0)) {
		if (xmlTextWriterWriteFormatAttribute(p->xw, BAD_CAST "label", "%s",
			descr) < 0)
			log_warnx("lldpctl",
			    "cannot add attribute 'label' to element %s", tag);
	}

	p->depth++;
}

static void
xml_attr(struct writer *w, const char *tag, const char *descr, const char *value)
{
	struct xml_writer_private *p = w->priv;
	char *escaped = xml_escape(value, p->tty);
	if (escaped) value = escaped;

	if (xmlTextWriterWriteFormatAttribute(p->xw, BAD_CAST tag, "%s",
		value ? value : "") < 0) {
		char *v = ctrl_escape(value);
		log_warnx("lldpctl", "cannot add attribute %s with value %s", tag,
		    v ? v : "(none)");
		free(v);
	}
	free(escaped);
}

static void
xml_data(struct writer *w, const char *data)
{
	struct xml_writer_private *p = w->priv;
	char *escaped = xml_escape(data, p->tty);
	if (escaped) data = escaped;

	if (xmlTextWriterWriteString(p->xw, BAD_CAST(data ? data : "")) < 0) {
		char *v = ctrl_escape(data);
		log_warnx("lldpctl", "cannot add '%s' as data to element",
		    v ? v : "(none)");
		free(v);
	}
	free(escaped);
}

static void
xml_end(struct writer *w)
{
	struct xml_writer_private *p = w->priv;

	if (xmlTextWriterEndElement(p->xw) < 0)
		log_warnx("lldpctl", "cannot end element");

	if (--p->depth == 0) {
		int failed = 0;

		if (xmlTextWriterEndDocument(p->xw) < 0) {
			log_warnx("lldpctl", "cannot finish document");
			failed = 1;
		}

		xmlFreeTextWriter(p->xw);
		if (!failed) {
			xmlDocDump(p->fh, p->doc);
			fflush(p->fh);
		}
		xmlFreeDoc(p->doc);
	}
}

static void
xml_finish(struct writer *w)
{
	struct xml_writer_private *p = w->priv;
	if (p->depth != 0) {
		log_warnx("lldpctl", "unbalanced tags");
		/* memory leak... */
	}

	free(p);
	free(w);
}

struct writer *
xml_init(FILE *fh, int tty)
{

	struct writer *result;
	struct xml_writer_private *priv;

	priv = malloc(sizeof(*priv));
	if (!priv) {
		fatalx("lldpctl", "out of memory");
		return NULL;
	}
	priv->fh = fh;
	priv->depth = 0;
	priv->tty = tty;

	result = malloc(sizeof(struct writer));
	if (!result) fatalx("lldpctl", "out of memory");

	result->priv = priv;
	result->start = xml_start;
	result->attr = xml_attr;
	result->data = xml_data;
	result->end = xml_end;
	result->finish = xml_finish;

	return result;
}
