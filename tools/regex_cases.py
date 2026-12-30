"""Black-box checks for Suricata payload expressions and legacy HTTP flags."""


def add_cases(c):
    cases = [
        ("limit_override", r'pcre:"/^Book7$/O";', [b"Book7"], [b"Book8"]),
        ("anchored", r'pcre:"/Book/A";', [b"Book7"], [b"xBook7"]),
        ("end_only", r'pcre:"/Book$/E";', [b"Book"], [b"Book\n"]),
        ("ungreedy", r'pcre:"/Bo+/G"; content:"o"; within:1;', [b"Book"], [b"Bok"]),
        ("positive_lookahead", r'pcre:"/Book(?=7)/";', [b"Book7"], [b"Book8"]),
        ("negative_lookahead", r'pcre:"/Book(?!7)/";', [b"Book8"], [b"Book7"]),
        ("positive_lookbehind", r'pcre:"/(?<=Book)7/";', [b"Book7"], [b"List7"]),
        ("negative_lookbehind", r'pcre:"/(?<!Book)7/";', [b"List7"], [b"Book7"]),
        ("numbered_reference", r'pcre:"/^(Book)-\1$/";', [b"Book-Book"], [b"Book-List"]),
        ("named_reference", r'pcre:"/^(?<tag>Book)-\k<tag>$/";', [b"Book-Book"], [b"Book-List"]),
        ("atomic_group", r'pcre:"/^(?>cat|catalog)7$/";', [b"cat7"], [b"catalog7"]),
        ("possessive", r'pcre:"/^Bo++(o|k)$/";', [b"Book"], [b"Boo"]),
        (
            "recursion",
            r'pcre:"/\((?:[^()]|(?R))*\)/"; content:"!"; within:1;',
            [b"(a(b)c)!"],
            [b"(a(b)c)."],
        ),
        ("conditional", r'pcre:"/^(Book)?(?(1)7|8)$/";', [b"Book7", b"8"], [b"Book8", b"7"]),
        ("caseless", r'pcre:"/^book$/i";', [b"Book"], [b"List"]),
        ("dotall", r'pcre:"/^Book.7$/s";', [b"Book\n7"], [b"Book\n8"]),
        ("multiline", r'pcre:"/^Book$/m";', [b"List\nBook\nEnd"], [b"List\nBooks\nEnd"]),
        ("extended", r'pcre:"/^ Book [0-9] $/x";', [b"Book5"], [b"BookX"]),
        ("relative", r'content:"Book:"; pcre:"/^[0-9]+$/R";', [b"Book:7"], [b"Book:A"]),
        ("raw_bytes", r'pcre:"/^Book7$/B";', [b"Book7"], [b"Book9"]),
        ("negated", r'pcre:!"/^Book7$/";', [b"List7"], [b"Book7"]),
        ("posix", r'pcre:"/^Book[[:digit:]]+$/";', [b"Book7"], [b"BookX"]),
        ("property", r'pcre:"/^Book\p{L}+$/";', [b"BookX"], [b"Book7"]),
        ("reset_group", r'pcre:"/^(?|(Book)|(List))-\1$/";', [b"List-List"], [b"Book-List"]),
        ("subroutine", r'pcre:"/^(?(DEFINE)(?<tag>[A-Z]+))(?&tag)$/";', [b"BOOK"], [b"Book"]),
        ("conditional_look", r'pcre:"/^(?(?=B)Book|List)$/";', [b"Book"], [b"Keys"]),
        ("relative_link", r'pcre:"/^(Book)-\g{-1}$/";', [b"Book-Book"], [b"Book-List"]),
        ("named_options", r'pcre:"/^(?i:book)(?-i:A)$/";', [b"BookA"], [b"Booka"]),
        ("linebreak", r'pcre:"/^Book\R7$/";', [b"Book\r\n7"], [b"Book7"]),
        ("atomic_accept", r'pcre:"/^(?>Book(*ACCEPT))Z$/";', [b"Book"], [b"List"]),
        (
            "recursive_atomic_condition",
            r'pcre:"/^(?(DEFINE)(?<word>(?>(?(R)Book|List))))(?&word)$/";',
            [b"Book"],
            [b"List"],
        ),
        (
            "recursive_assertion_condition",
            r'pcre:"/^(?(DEFINE)(?<word>(?=(?(R)Book|List))[A-Za-z]+))(?&word)$/";',
            [b"Book"],
            [b"List"],
        ),
        (
            "recursive_condition",
            r'pcre:"/^(?(DEFINE)(?<word>(?(R)Book|List)))(?&word)$/";',
            [b"Book"],
            [b"List"],
        ),
        (
            "named_recursive_condition",
            r'pcre:"/^(?(DEFINE)(?<word>(?>(?(R&word)Book|List))))(?&word)$/";',
            [b"Book"],
            [b"List"],
        ),
        (
            "call_commit",
            r'pcre:"/^(?(DEFINE)(?<word>B(*COMMIT)X))(?:(?&word)|Book)$/";',
            [b"Book"],
            [b"List"],
        ),
        (
            "call_prune",
            r'pcre:"/^(?(DEFINE)(?<word>B(*PRUNE)X))(?:(?&word)|Book)$/";',
            [b"Book"],
            [b"List"],
        ),
        (
            "call_skip",
            r'pcre:"/^(?(DEFINE)(?<word>B(*SKIP)X))(?:(?&word)|Book)$/";',
            [b"Book"],
            [b"List"],
        ),
        (
            "call_then",
            r'pcre:"/^(?(DEFINE)(?<word>o(*THEN)X|Book))B?(?&word)$/";',
            [b"Book"],
            [b"List"],
        ),
        (
            "leading_assertion_equals",
            r'pcre:"/(*pla:Book=)Book=/";',
            [b"Book="],
            [b"Book"],
        ),
        (
            "atomic_equals",
            r'pcre:"/(*atomic:A=B)/";',
            [b"A=B"],
            [b"A-B"],
        ),
        (
            "reset_nonempty",
            r'pcre:"/(*NOTEMPTY)^Book\K[0-9]*$/";',
            [b"Book7"],
            [b"Book"],
        ),
        (
            "forward_lookbehind",
            r'pcre:"/(?<=(?&tag))7(?(DEFINE)(?<tag>Book))/";',
            [b"Book7"],
            [b"List7"],
        ),
        (
            "conditional_lookbehind",
            r'pcre:"/(?<=(?(?=B)Book|List))7/";',
            [b"List7"],
            [b"Leaf7"],
        ),
        (
            "numbered_padding",
            r'pcre:"/^(Book)\g{01}$/";',
            [b"BookBook"],
            [b"BookList"],
        ),
        (
            "relative_subroutine",
            r'pcre:"/^(Book)\g<-1>$/";',
            [b"BookBook"],
            [b"BookList"],
        ),
        (
            "ignored_empty_quote",
            r'pcre:"/Bo\Q\E+k/";',
            [b"Book"],
            [b"Bk"],
        ),
        (
            "extended_hyphen",
            r'pcre:"/(?xx)^[A-Z -]+$/";',
            [b"A-B"],
            [b"A7B"],
        ),
        (
            "optional_group_anchor",
            r'pcre:"/B(?:^)?ook/";',
            [b"Book"],
            [b"List"],
        ),
    ]
    for i, (title, options, pos, neg) in enumerate(cases):
        port, sid = 9550 + i, 930001 + i
        c.rule(sid, f"udp any any -> any {port}", options)
        for kind, samples in [("yes", pos), ("no", neg)]:
            for n, payload in enumerate(samples):
                c.add(f"{title}-{kind}-{n}", port, payload, [sid] if kind == "yes" else [], udp=True)
    http_checks = [
        ("U", "bookseven"),
        ("I", "%62ookseven"),
        ("H", "catalogseven"),
        ("D", "catalogseven"),
        ("M", "^POST$"),
        ("C", "kind=bookseven"),
        ("P", "bookseven"),
        ("V", "agentseven"),
        ("W", "^books[.]test$"),
        ("Q", "bookseven"),
        ("S", "^200$"),
        ("Y", "^OK$"),
    ]
    for j, (flag, pat) in enumerate(http_checks):
        port, sid = 9600 + j, 940001 + j
        direction = "to_client" if flag in "QSY" else "to_server"
        header = (
            f"http any {port} -> any any" if direction == "to_client" else f"http any any -> any {port}"
        )
        c.rule(sid, header, f'flow:{direction},established; pcre:"/{pat}/{flag}";')
        for yes in [True, False]:
            if yes:
                text, method, uri, host, code, mark = (
                    "bookseven",
                    "POST",
                    "/%62ookseven",
                    "books.test",
                    "200 OK",
                    "seven",
                )
            else:
                text, method, uri, host, code, mark = (
                    "bookeight",
                    "PUT",
                    "/%62ookeight",
                    "lists.test",
                    "404 Missing",
                    "eight",
                )
            req = (
                f"{method} {uri} HTTP/1.1\r\nHost: {host}\r\nX-Sample: catalog{mark}\r\nCookie: kind={text}\r\nUser-Agent: agent{mark}\r\nContent-Type: text/plain\r\nContent-Length: {len(text)}\r\n\r\n{text}"
            ).encode()
            reply = (
                f"HTTP/1.1 {code}\r\nContent-Type: text/plain\r\nContent-Length: {len(text)}\r\n\r\n{text}"
            ).encode()
            c.add(f"http-{flag}-{int(yes)}", port, req, [sid] if yes else [], reply)
