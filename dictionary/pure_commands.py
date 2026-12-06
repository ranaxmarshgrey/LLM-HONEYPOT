"""Bounded, in-memory implementations of deterministic shell utilities."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
from math import isqrt
import re


PURE_COMMANDS = frozenset({
    "printf", "echo", "seq", "expr", "basename", "dirname", "factor", "test",
    "[", "true", "false", "wc", "sort", "uniq", "head", "tail", "cut", "tr",
    "rev", "date", "sleep", "yes", "env", "export", "which", "type", "history",
    "getent",
})
MAX_LINES = 512


def escape_output(value: str) -> str:
    """Expand the shell's common escaped output characters."""
    escapes = {"a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n",
               "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}

    def replace(match: re.Match) -> str:
        text = match[1]
        if text.startswith("x") and len(text) > 1:
            return chr(int(text[1:], 16))
        if text[0] in "01234567":
            return chr(int(text, 8) % 256)
        return escapes.get(text, match[0])

    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", replace, value)


def printf(args: list[str]) -> str:
    """Format common bash printf conversions without executing a shell."""
    if not args:
        return "printf: usage: printf [-v var] format [arguments]"
    fmt, *values = args
    fmt = escape_output(fmt)
    pattern = re.compile(r"%%|%([0-9]{0,3})([sbdixX])")
    slots = sum(match[0] != "%%" for match in pattern.finditer(fmt))
    if slots == 0:
        return fmt.replace("%%", "%").removesuffix("\n")
    chunks = []
    for index in range(0, max(1, len(values)), slots):
        supplied = iter(values[index:index + slots])

        def replace(match: re.Match) -> str:
            if match[0] == "%%":
                return "%"
            width, kind = match.groups()
            value = next(supplied, "")
            if kind == "b":
                value = escape_output(value)
            elif kind != "s":
                try:
                    number = int(value or "0", 10)
                except ValueError:
                    number = 0
                value = format(number, kind) if kind in ("x", "X") else str(number)
            return value.rjust(int(width or 0), "0" if width.startswith("0") else " ")

        chunks.append(pattern.sub(replace, fmt))
    return "".join(chunks)[:65536].removesuffix("\n")


def seq(args: list[str]) -> str:
    """Produce a finite sequence without allocating unbounded output."""
    if not 1 <= len(args) <= 3:
        return "seq: expected one to three operands"
    try:
        numbers = [Decimal(value) for value in args]
        if any(not n.is_finite() or abs(n) > 10**12 or n.as_tuple().exponent < -20 for n in numbers):
            return "seq: invalid floating point argument"
        start, increment, end = ([Decimal(1), Decimal(1)] + numbers if len(numbers) == 1
                                 else [numbers[0], Decimal(1), numbers[1]] if len(numbers) == 2
                                 else numbers)
        if not increment:
            return "seq: invalid Zero increment value"
        precision = max(0, -min(start.as_tuple().exponent, increment.as_tuple().exponent))
        total = min(MAX_LINES, max(0, int((end - start) // increment) + 1))
        if (end - start) * increment < 0:
            return ""
        return "\n".join(f"{start + i * increment:.{precision}f}" for i in range(total))
    except (InvalidOperation, ValueError):
        return "seq: invalid floating point argument"


def basename(args: list[str]) -> str:
    """Return the final component of a POSIX path with an optional suffix removed."""
    if not args:
        return "basename: missing operand"
    name = args[0].rstrip("/").rsplit("/", 1)[-1] or ("/" if args[0] else "")
    if len(args) > 1 and args[1] and name != args[1]:
        name = name.removesuffix(args[1])
    return name


def dirname(args: list[str]) -> str:
    """Return the directory component of each supplied POSIX path."""
    if not args:
        return "dirname: missing operand"
    result = []
    for value in args:
        trimmed = value.rstrip("/")
        directory, separator, _ = trimmed.rpartition("/")
        result.append(directory.rstrip("/") or ("/" if separator or value.startswith("/") else "."))
    return "\n".join(result)


def factor(args: list[str]) -> str:
    """Factor non-negative integers with a bounded trial-division workload."""
    outputs = []
    for value in args:
        if not re.fullmatch(r"\+?[0-9]{1,12}", value):
            return f"factor: {value!r} is not a valid positive integer"
        number = int(value)
        remaining = number
        factors = []
        for divisor in range(2, isqrt(number) + 1):
            if divisor * divisor > remaining:
                break
            while remaining % divisor == 0:
                factors.append(str(divisor))
                remaining //= divisor
        if remaining > 1:
            factors.append(str(remaining))
        outputs.append(f"{number}:" + (" " + " ".join(factors) if factors else ""))
    return "\n".join(outputs)


def expr(args: list[str]) -> str:
    """Evaluate common integer and comparison forms without an interpreter."""
    if len(args) == 1:
        return args[0]
    if len(args) != 3:
        return "expr: syntax error"
    left, operator, right = args
    if operator in ("=", "!="):
        return str(int((left == right) == (operator == "=")))
    if not (re.fullmatch(r"-?\d{1,100}", left) and re.fullmatch(r"-?\d{1,100}", right)):
        return "expr: non-integer argument"
    x, y = int(left), int(right)
    if operator == "+":
        return str(x + y)
    if operator == "-":
        return str(x - y)
    if operator == "*":
        return str(x * y)
    if operator in ("/", "%"):
        if not y:
            return "expr: division by zero"
        quotient = (abs(x) // abs(y)) * (-1 if (x < 0) != (y < 0) else 1)
        return str(quotient if operator == "/" else x - quotient * y)
    return "expr: syntax error"


ARGUMENT_UTILITIES = {"printf": printf, "seq": seq, "expr": expr, "basename": basename,
                      "dirname": dirname, "factor": factor}


def handle_argument_utility(fakefs, session, cmd) -> str:
    """Simulate an argument-only command through the dictionary."""
    return ARGUMENT_UTILITIES[cmd.binary](cmd.operands)


def handle_empty(fakefs, session, cmd) -> str:
    """Produce the empty display used by non-printing commands."""
    return ""


def handle_yes(fakefs, session, cmd) -> str:
    """Produce a bounded stream for deterministic pipeline operations."""
    text = " ".join(cmd.operands) or "y"
    return "\n".join([text] * min(MAX_LINES, 65536 // (len(text) + 1)))


STREAM_COMMANDS = {"head", "tail", "wc", "sort", "uniq", "cut", "tr", "rev"}


def transform_stream(binary: str, args: list[str], text: str) -> str:
    """Apply a supported text filter to simulated input."""
    lines = text.splitlines()
    if binary in ("head", "tail"):
        number = 10
        if args and re.fullmatch(r"-\d+", args[0]):
            number = int(args[0][1:])
        if len(args) > 1 and args[0] == "-n" and args[1].isdigit():
            number = int(args[1])
        selected = lines[:number] if binary == "head" else lines[-number:] if number else []
        return "\n".join(selected)
    if binary == "wc":
        terminated = text + "\n" if text and not text.endswith("\n") else text
        counts = {"l": terminated.count("\n"), "w": len(text.split()),
                  "m": len(terminated), "c": len(terminated.encode("utf-8"))}
        flags = "".join(x[1:] for x in args if x.startswith("-"))
        return " ".join(str(counts[key]) for key in "lwmc" if key in (flags or "lwc"))
    if binary == "sort":
        return "\n".join(sorted(lines, reverse="-r" in args))
    if binary == "uniq":
        return "\n".join(line for index, line in enumerate(lines)
                         if not index or line != lines[index - 1])
    if binary == "rev":
        return "\n".join(line[::-1] for line in lines)
    if binary == "tr":
        if len(args) == 2 and args[0] == "-d":
            return text.translate(str.maketrans("", "", escape_output(args[1])))
        if len(args) != 2 or not args[1]:
            return "tr: missing operand"
        first, second = map(escape_output, args)
        source, target = (_expand_ranges(first), _expand_ranges(second))
        return text.translate(str.maketrans(source, target.ljust(len(source), target[-1])[:len(source)]))
    delimiter, selection, mode = "\t", None, "f"
    index = 0
    while index < len(args):
        token = args[index]
        if token.startswith(("-d", "-f", "-c")):
            option = token[1]
            value = token[2:]
            if not value and index + 1 < len(args):
                index += 1
                value = args[index]
            if option == "d":
                delimiter = value
            else:
                selection, mode = value, option
        index += 1
    if not selection or not delimiter:
        return "cut: you must specify a list of bytes, characters, or fields"
    indices = set()
    for item in selection.split(","):
        if not re.fullmatch(r"\d{1,5}(?:-\d{0,5})?", item):
            return "cut: invalid field value"
        start, sep, end = item.partition("-")
        indices.update(range(int(start) - 1, int(end) if end else 8192 if sep else int(start)))
    if mode == "c":
        return "\n".join("".join(char for i, char in enumerate(line) if i in indices) for line in lines)
    return "\n".join(delimiter.join(field for i, field in enumerate(line.split(delimiter))
                                    if i in indices)
                     if delimiter in line or "-s" in args else line for line in lines)


def _expand_ranges(text: str) -> str:
    """Expand ascending ASCII character ranges in a tr operand."""
    return re.sub(r"([!-~])-([!-~])",
                  lambda m: "".join(map(chr, range(ord(m[1]), ord(m[2]) + 1))) or m[0], text)


def handle_stream_utility(fakefs, session, cmd) -> str:
    """Filter a file from the simulated filesystem when no pipe supplies input."""
    path = cmd.args[-1] if cmd.args else ""
    if cmd.binary in ("cut", "tr") or not path:
        return transform_stream(cmd.binary, cmd.operands, "")
    resolved = fakefs.resolve_path(session.current_directory, path)
    value = session.overlay.get_content(resolved, fakefs)
    if value is None:
        return f"{cmd.binary}: {path}: No such file or directory"
    return transform_stream(cmd.binary, cmd.operands[:-1], value)


def command_success(cmd, session, fakefs, source: str, output: str) -> bool:
    """Infer success for supported simulated conditionals and errors."""
    if cmd.binary == "false":
        return False
    if cmd.binary not in ("test", "["):
        return source not in {"error", "fallback"} and not output.startswith((
            "ls: cannot access", "bash: cd:", "cat: ", "mkdir: cannot create",
        ))
    args = cmd.operands
    if cmd.binary == "[":
        if not args or args[-1] != "]":
            return False
        args = args[:-1]
    if len(args) == 1:
        return bool(args[0])
    if len(args) == 2:
        flag, operand = args
        if flag == "-n":
            return bool(operand)
        if flag == "-z":
            return not operand
        path = fakefs.resolve_path(session.current_directory, operand)
        checker = {"-f": session.overlay.is_file, "-d": session.overlay.is_directory,
                   "-e": session.overlay.exists}.get(flag)
        return bool(checker and checker(path, fakefs))
    if len(args) == 3:
        left, operator, right = args
        if operator in ("=", "=="):
            return left == right
        if operator == "!=":
            return left != right
        try:
            x, y = int(left), int(right)
        except ValueError:
            return False
        return {"-eq": x == y, "-ne": x != y, "-gt": x > y, "-lt": x < y,
                "-ge": x >= y, "-le": x <= y}.get(operator, False)
    return False


def sleep_duration(args: list[str]) -> float:
    """Read common duration operands with a bounded simulated wait."""
    if not args:
        raise ValueError("sleep: missing operand")
    seconds = 0.0
    for value in args:
        match = re.fullmatch(r"(\d{1,9}(?:\.\d{1,9})?|\.\d{1,9})([smhd]?)", value)
        if match is None:
            raise ValueError(f"sleep: invalid time interval {value!r}")
        magnitude, unit = match.groups()
        seconds += float(magnitude) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return min(seconds, 2.0)
