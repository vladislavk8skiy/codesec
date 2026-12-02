"""Deterministic lexical feature policy; no labels or corpus statistics are used.

All user identifiers share one token, so a special replacement token for just
Juliet good/bad names cannot itself reveal which identifiers were masked.
This is lexical anonymization, not C parsing: operators, constants, control-flow
shape and repeated benchmark templates remain available to the model.
"""
from __future__ import annotations

import re

# A fixed language/API vocabulary, not a vocabulary fitted to the dataset.
C_KEYWORDS = frozenset("""auto break case char const continue default do double
else enum extern float for goto if inline int long register restrict return
short signed sizeof static struct switch typedef union unsigned void volatile
while _Alignas _Alignof _Atomic _Bool _Complex _Generic _Imaginary _Noreturn
_Static_assert _Thread_local""".split())
C_API = frozenset("""NULL malloc calloc realloc free alloca memcpy memmove memset
memcmp memchr strcpy strncpy strcat strncat strlen strcmp strncmp strchr strstr
printf fprintf sprintf snprintf scanf fscanf sscanf gets fgets puts fputs
getchar putchar fopen fclose fread fwrite fseek ftell feof ferror fflush
getenv system abort exit atoi atol strtol strtoul rand srand time read write
close open socket connect accept recv send bind listen shutdown sizeof""".split())
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
# Consume numeric suffixes and exponents together instead of treating them as names.
NUMBER = re.compile(r"(?:0[xX][0-9a-fA-F]+(?:\.[0-9a-fA-F]*)?(?:[pP][+-]?[0-9]+)?|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)[uUlLfF]*")
OPERATOR = re.compile(r"<<=|>>=|\.\.\.|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||\*=|/=|%=|\+=|-=|&=|\^=|\|=|##")
LITERAL_START = re.compile(r"(?:u8|[uUL])?([\"'])")
QUOTED_MESSAGE = re.compile(r"(['\"`])((?:\\.|(?!\1).)*?)\1")
LABEL_IDENTIFIER = re.compile(r"\b[A-Za-z_][A-Za-z_0-9]*(?:good|bad|CWE[0-9]+)[A-Za-z_0-9]*\b|\b(?:good|bad|CWE[0-9]+)[A-Za-z_0-9]*\b", re.I)
MESSAGE_PATH = re.compile(r"(?:file://|https?://|[A-Za-z]:[\\/]|/)[^\s'\"`<>]+")


def normalize_code(text: str) -> str:
    """Discard comments/literal text and uniformly anonymize C identifiers.

    Unterminated comments/literals consume the remaining fragment. Whitespace is
    canonicalized between tokens, so applying the policy twice is safe.
    """
    tokens = []
    index = 0
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        if text.startswith("//", index):
            end = text.find("\n", index + 2)
            index = len(text) if end < 0 else end + 1
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            index = len(text) if end < 0 else end + 2
            continue
        literal = LITERAL_START.match(text, index)
        if literal:
            quote = literal.group(1)
            content_start = literal.end()
            cursor = content_start
            while cursor < len(text):
                if text[cursor] == "\\":
                    cursor += 2
                elif text[cursor] == quote:
                    break
                else:
                    cursor += 1
            content = text[content_start:cursor]
            if quote == "'" and (len(content) == 1 or re.fullmatch(r"\\(?:[abfnrtv\\'\"?]|[0-7]{1,3}|x[0-9a-fA-F]+)", content)):
                tokens.append("'" + content + "'")
            else:
                tokens.append('"__str"' if quote == '"' else "'__char'")
            index = min(cursor + 1, len(text))
            continue
        number = NUMBER.match(text, index)
        if number:
            tokens.append(number.group())
            index = number.end()
            continue
        identifier = IDENTIFIER.match(text, index)
        if identifier:
            value = identifier.group()
            tokens.append(value if value in C_KEYWORDS or value in C_API else "__id")
            index = identifier.end()
            continue
        operator = OPERATOR.match(text, index)
        if operator:
            tokens.append(operator.group())
            index = operator.end()
            continue
        tokens.append(text[index])
        index += 1
    return " ".join(tokens)


def normalize_message(text: str) -> str:
    """Preserve diagnostic prose while anonymizing embedded source expressions."""
    text = MESSAGE_PATH.sub("__path", text)
    text = QUOTED_MESSAGE.sub(lambda match: match.group(1) + normalize_code(match.group(2)) + match.group(1), text)
    text = LABEL_IDENTIFIER.sub("__id", text)
    return " ".join(text.split())
