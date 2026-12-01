# Bundled parser

`acorn.cjs` is the unmodified `package/dist/acorn.js` from the acorn 8.19.0 npm distribution. The upstream license accompanies it in `ACORN-LICENSE`. The agent plugin loads this copy offline.

- npm tarball integrity (SHA-512) `sha512-oJlA3XiRm7Cyk6qFD2Jn8ak9B7jSy0qy00ADO3+8dpT0LSjFihQYv4C02LFCSYJV3Q37xYwwRy5m+IpIiUzqWw==`
- Bundled file SHA-256 `b95392d79457d0357555c5ed3e56302d074b92dff119bcf3b44179500b10e9df`

The bundled file is not modified. `lib/js-parse.cjs` is the only module that loads it, and it extends the parser class at run time so that scope lookups and regular expression literals take bounded work on one file. Stock acorn searches the name arrays of a scope for every new binding and every name of a local export list, copies each `var` name to every enclosing block, walks down the scope stack for every identifier, and validates and compiles every regular expression pattern. The extension answers the same questions from maps and from what it notes when a scope is entered, and it finds the end of a regular expression literal with the lexical grammar and checks only the flags. Consequence for callers: the pattern of a regular expression literal is not validated, so a file whose only fault is an invalid pattern now parses, and the `Literal.value` of a regular expression literal is always `null` (`Literal.regex` holds the pattern and the flags). Everything else, including duplicate-declaration and undefined-export errors, is the same as with `acorn.parse`.
