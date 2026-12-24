# Changelog

## Unreleased

### Changed
- **Breaking for scripts that read the exit code:** an unexpected error ended with Python's exit code 1, which was
  not one of unwrap's documented codes. It now exits `2`, the error code, with the traceback (escaped) on stderr.

### Security
- Text read from the input (script lines, shortcut fields, file names, evidence, indicators) is escaped for the
  terminal by Unicode category, not by a list of ranges: every control (Cc), format (Cf: bidi marks, zero-width and
  tag characters, U+00AD, U+061C), line or paragraph separator (Zl, Zp), lone surrogate (Cs) and code point
  unassigned in the running Python's Unicode (Cn) is shown as `\xNN`, `\uNNNN` or `\UNNNNNNNN`. Before, among
  others, tag characters and unassigned code points reached the terminal raw. Private-use characters stay as they
  are; JSON output is unchanged.
- An unexpected error (a bug) printed Python's traceback raw, and a traceback can quote the input. Every line of it
  is now escaped the same way.
- A usage error repeated the offending argument raw (`unrecognized arguments: ...`), and a file name can start with
  `-`. The message is now escaped; argparse's wording and exit code 2 are unchanged.

### Tests
- `test_vbscript` is skipped, with a reason, only when cscript refuses to load the generated script because
  antivirus flagged it ("virus or potentially unwanted software"); any other output is compared and fails on a
  mismatch. Before, the refusal ended as an error with no clear cause. Antivirus is not touched.
- The cost tests (`Timed`) and the bounded-read test are timed by CPU time in the test's own process, not wall time,
  so load from other programs does not count against them.
- `tests/obfuscator.py` is again the file published in 0.3.0, byte for byte. Microsoft Defender quarantined the version
  of commit `2f301bd`, which differs only in three section comments. Defender still flags that version and Microsoft
  has not reviewed the detection; it may flag this one later. README says what to expect.

## 0.3.0

### Security
- Regular expressions written by the script (`-replace`, `.replace(/re/)`) were run by Python's
  backtracking engine as they were: `(a+)+$` on 26 characters took 16 s and doubled with every character,
  `a*a*a*b` on 3,000 characters ran over a minute. Only patterns Python runs in linear time are folded now,
  and pattern length x subject length is capped, plain text included (`-replace` ignores case, and a
  10,000-character literal over a 2 MB string ran over two minutes), with every repeat count weighed as
  that many characters (`a{100000}b` over 200,000 characters took 64 s); the rest is left in place, unfolded.
- A repeat count Python refuses (`a{99999999999}` in `-replace` or `.replace(/re/)`) crashed the run, also
  on 0.2.0; it is left unfolded.
- Folds grew without bound: a packer's word list used 403 MB, a `set` variable expanding into itself
  42 M characters; `-f`, `-join` separators, `[char[]]` separators, constant variables and `%var%`
  multiplied the same way. Every fold
  now checks the size it would build first, and none may make a layer larger than 20 MB. The folds made
  before that are kept and the limit is reported.
- Memory: 130 bytes of JavaScript `.replaceAll` x7 (10 M characters) used 2.2 GB, because the escape
  scanner kept a backtracking frame per character; 59 MB now. Constant propagation copied a variable's
  value for every use before checking the size (425 MB -> 108 MB for 300 variables used 1,000 times).
- Quadratic regexes on crafted input, each over 60 s on 0.2.0 and under a second now: unclosed
  PowerShell here-strings, unclosed `<script` tags, JavaScript literals full of `\x` escapes, packer
  headers, many variables (one scan per variable), e-mail addresses in a run of `a.`, `.run(` and
  `net user` behaviours, HTML smuggling evidence on a long line, long names in a shortcut's shell items.
- A number of over 4,300 digits (`[-1..-N]`, `{N}`, `%v:~N%`, `-bxor N`, a packer radix) crashed the run
  on Python 3.11+; it is left unfolded.
- A shortcut's UTF-16 path was read two bytes at a time in Python: a forged 57 MB path without a
  terminator took 9 s, before `--timeout` applies; it is decoded at once now.
- A shortcut whose shell item list was cut short was rejected as damaged and its arguments were lost;
  the list is now read up to the cut.
- Terminal injection: script text, shortcut fields (working directory, icon, machine name), evidence,
  indicators and the file name reached the terminal raw, so `ESC[2J`, `ESC]0;…`, a newline in a field or
  U+202E could clear the screen, rename the terminal, add a fake line or reverse a name. They are
  printed escaped, and so is the error message that names an unreadable file.
- `--layers-dir` crashed on a layer holding a lone surrogate (from a `\ud800` escape); it is written as
  `\ud800`. Only `layer-NN.txt` text files are ever written; binary payloads are never written.
- Input is read with a bound (80 MB) instead of whole, so a huge file or a device is refused at once.
- `--timeout` (60 s by default, `timeout=` in the library, no limit there by default) is checked between
  rewrite rules and decoders.

### Detection
- PowerShell `'abc'.Replace('', 'x')` was folded to `'xaxbxcx'`; .NET throws there, so it is left as is.
  VBScript `Replace("abc", "", "x")` returns `"abc"` (both checked on Windows PowerShell 5.1 and cscript).
- The English word "execute" (a comment, a message, `Execute-Backup`) was reported as T1059 "executes
  code it built at run time"; only VBScript's `Execute` / `ExecuteGlobal` statements are now.
- Every behaviour has its evidence, the layer it was read from, a basis (container structure or keyword)
  and a strength (`weak` for keywords).
- Regression: 2,304 inputs (every technique, 1,800 random stacks, batch launchers, the samples, shortcuts,
  HTML pages, benign scripts) give the same layers, indicators and behaviours as 0.2.0.

### Known limitations
- One rule's pass over one layer is not interrupted by `--timeout`; the library has no time limit unless
  `timeout=` is given.
- Memory is bounded per layer (20 MB), not across the 32 layers: a chain of 15 MB stages used 480 MB.
- Script regexes outside the linear subset stay unfolded, so such a layer is only partly folded.
- A here-string whose body holds an opener of its own kind is not read as one literal.
- E-mail addresses are found with a local part of at most 64 characters.
- The behaviour change for "execute" is pattern-based: an English sentence that starts a line with
  `Execute` followed by one word and the end of the line still matches.

### Output
- JSON `schema_version: 2`, additive only: `complete`, `limits_hit`, and per behaviour `basis`,
  `strength` and `layer`.
- The text report lists every limit hit and says when the analysis is incomplete; keyword behaviours
  are labelled weak.
