#!/usr/bin/env python3
"""Minimal CommonMark (0.30/0.31, GFM-identical here) inline scanner for code spans + backslash escapes.
Implements spec §6.1 (backslash escapes) and §6.3 (code spans) only; enough to decide whether a
backslash breaks a code span or renders literally. Pure Python, deterministic."""
import string
PUNCT = set(string.punctuation)  # ASCII punctuation per spec

def scan(text):
    """Yield tokens: ('code', raw_content, start, end) | ('esc', ch, pos) | ('bs_literal', pos) | ('tick_literal', n, pos) | ('text', ch, pos)"""
    i, n = 0, len(text)
    out = []
    while i < n:
        c = text[i]
        if c == "\\":
            if i + 1 < n and text[i+1] in PUNCT:
                out.append(("esc", text[i+1], i)); i += 2; continue
            out.append(("bs_literal", i)); i += 1; continue
        if c == "`":
            j = i
            while j < n and text[j] == "`": j += 1
            run = j - i
            # search closing run of exactly `run` backticks
            k = j; found = -1
            while k < n:
                if text[k] == "`":
                    m = k
                    while m < n and text[m] == "`": m += 1
                    if m - k == run:
                        found = k; break
                    k = m
                else:
                    k += 1
            if found >= 0:
                content = text[j:found]
                out.append(("code", content, i, found + run)); i = found + run; continue
            out.append(("tick_literal", run, i)); i = j; continue
        out.append(("text", c, i)); i += 1
    return out

def code_display(content):
    c = content.replace("\n", " ")
    if len(c) >= 2 and c[0] == " " and c[-1] == " " and c.strip(" "):
        c = c[1:-1]
    return c

def selftest():
    # CommonMark spec examples (0.30 #338/#328/#329 equivalents)
    t = scan("`foo\\`bar`")
    assert t[0][0] == "code" and t[0][1] == "foo\\", t
    rest = "".join(x[1] if x[0] in ("text", "esc") else ("`" * x[1] if x[0] == "tick_literal" else "") for x in t[1:])
    assert rest == "bar`", rest
    t = scan("``foo`bar``"); assert t[0][0] == "code" and t[0][1] == "foo`bar"
    t = scan("` `` `"); assert t[0][0] == "code" and code_display(t[0][1]) == "``"
    t = scan("\\`not code`"); assert t[0] == ("esc", "`", 0) and t[-1][0] == "tick_literal"
    return True

if __name__ == "__main__":
    print("selftest", selftest())
