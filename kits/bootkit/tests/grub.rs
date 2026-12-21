//! Stubs for ROADMAP.md rows. Each stays `#[ignore]` with its row id until the row is built; never delete one.

use bootkit::grub::{self, ENV_SIGNATURE, EntryKind, EnvBlock, EnvError};
#[test]
#[ignore = "grub.cfg.lex: not built; see ROADMAP.md"]
fn grub_cfg_lex() {}

#[test]
fn grub_cfg_entries() {
    let cfg = b"set default=0
set timeout=\"5\"
# comment
menuentry 'Example GNU/Linux' --class gnu-linux --id example-gnu-linux {
	linux /vmlinuz root=/dev/sda1 quiet
	initrd /initrd.img
}
submenu \"Advanced\" --id=adv {
  menuentry \"Old \\\" kernel\" {
    if true; then
      linux /old
    fi
  }
}
menuentry Windows
{
  chainloader +1
}
";
    let c = grub::scan(cfg).unwrap();
    assert_eq!(c.settings.len(), 2);
    assert_eq!(
        (c.settings[0].name.as_str(), c.settings[0].value.as_str()),
        ("default", "0")
    );
    assert_eq!(c.settings[1].value, "5", "double quotes are removed");
    assert_eq!(c.entries.len(), 4);
    let e = &c.entries[0];
    assert_eq!(e.kind, EntryKind::Menuentry);
    assert_eq!(e.title, "Example GNU/Linux");
    assert_eq!(e.id.as_deref(), Some("example-gnu-linux"));
    assert_eq!(e.classes, ["gnu-linux"]);
    assert_eq!(e.commands.len(), 2);
    assert_eq!(e.commands[0].name, "linux");
    assert_eq!(e.commands[0].args, ["/vmlinuz", "root=/dev/sda1", "quiet"]);
    let sub = &c.entries[1];
    assert_eq!(
        (sub.kind, sub.title.as_str(), sub.id.as_deref()),
        (EntryKind::Submenu, "Advanced", Some("adv"))
    );
    assert_eq!(sub.submenu_depth, 0);
    assert_eq!(sub.commands.len(), 0);
    let inner = &c.entries[2];
    assert_eq!(
        inner.title, "Old \" kernel",
        "an escaped quote inside double quotes"
    );
    assert_eq!(inner.submenu_depth, 1);
    assert_eq!(
        inner
            .commands
            .iter()
            .map(|x| x.name.as_str())
            .collect::<Vec<_>>(),
        ["if", "then", "linux", "fi"]
    );
    let win = &c.entries[3];
    assert_eq!(win.title, "Windows");
    assert_eq!(
        win.commands.len(),
        1,
        "a brace on the next line still opens the block"
    );
    assert_eq!(win.commands[0].name, "chainloader");
    // a command after the block is not attributed to the entry, and a stray brace is harmless
    let c = grub::scan(
        b"menuentry a {
}
linux /x
}
}
",
    )
    .unwrap();
    assert_eq!(c.entries[0].commands.len(), 0);
    assert_eq!(grub::scan(&[0xFF]), Err(grub::GrubError::NotUtf8));
}

/// The commands of the first entry, each as its words.
fn commands(cfg: &[u8]) -> Vec<Vec<String>> {
    let c = grub::scan(cfg).unwrap();
    c.entries[0]
        .commands
        .iter()
        .map(|x| [std::slice::from_ref(&x.name), &x.args].concat())
        .collect()
}

fn settings(cfg: &[u8]) -> Vec<(String, String)> {
    let c = grub::scan(cfg).unwrap();
    c.settings.into_iter().map(|s| (s.name, s.value)).collect()
}

#[test]
fn grub_quoted_braces_are_text() {
    let cfg = br#"menuentry '{' --id "}" --class \{ {
  echo '}' "{" \} ';' '|'
  linux /k
}
"#;
    let c = grub::scan(cfg).unwrap();
    assert_eq!(c.entries[0].title, "{");
    assert_eq!(c.entries[0].id.as_deref(), Some("}"));
    assert_eq!(c.entries[0].classes, ["{"]);
    assert_eq!(
        commands(cfg),
        [vec!["echo", "}", "{", "}", ";", "|"], vec!["linux", "/k"]]
    );
}

#[test]
fn grub_braced_variables_stay_in_the_word() {
    let cfg = b"set root=${x}
menuentry ${t} {
  linux ($root)/k-${ver}.img ${?} $y \"${z}\"
}
";
    assert_eq!(settings(cfg), [("root".into(), "${x}".into())]);
    assert_eq!(grub::scan(cfg).unwrap().entries[0].title, "${t}");
    assert_eq!(
        commands(cfg),
        [["linux", "($root)/k-${ver}.img", "${?}", "$y", "${z}"]]
    );
    // not a reference: the brace is a real one, and an escaped `$` starts none
    for open in [
        "menuentry a${ linux /k }",
        "menuentry a${\nlinux /k }",
        "menuentry \\${ linux /k }",
    ] {
        assert_eq!(commands(open.as_bytes()), [["linux", "/k"]], "{open}");
    }
}

#[test]
fn grub_semicolon_ends_a_command() {
    assert_eq!(
        settings(b"set a=1; set b=2;set c=3\n"),
        [("a", "1"), ("b", "2"), ("c", "3")].map(|(n, v)| (n.into(), v.into()))
    );
    assert_eq!(
        commands(b"menuentry a {\n true; linux /x;initrd /y ;\n}\n"),
        [vec!["true"], vec!["linux", "/x"], vec!["initrd", "/y"]]
    );
    // a comment may start right after it, and hides what follows
    assert_eq!(
        settings(b"set a=1;# set b=2; {\nset c=3\n"),
        [("a", "1"), ("c", "3")].map(|(n, v)| (n.into(), v.into()))
    );
}

#[test]
fn grub_one_line_entry_keeps_its_commands() {
    let cfg = b"submenu s { menuentry a { linux /x; initrd /y }; menuentry b {boot} }
set after=1
";
    let c = grub::scan(cfg).unwrap();
    let got: Vec<_> = c
        .entries
        .iter()
        .map(|e| (e.title.as_str(), e.submenu_depth, e.commands.len()))
        .collect();
    assert_eq!(got, [("s", 0, 0), ("a", 1, 2), ("b", 1, 1)]);
    assert_eq!(c.entries[1].commands[1].args, ["/y"]);
    assert_eq!(c.entries[2].commands[0].name, "boot");
    assert_eq!(c.settings.len(), 1, "every block was closed");
}

#[test]
fn grub_backslash_newline_joins_lines() {
    for nl in ["\n", "\r\n"] {
        let cfg = "menuentry a \\\n--id b {\n  linux /vm\\\nlinuz \\\n    quiet \"x\\\ny\"\n}\n"
            .replace('\n', nl);
        let c = grub::scan(cfg.as_bytes()).unwrap();
        assert_eq!(c.entries[0].id.as_deref(), Some("b"));
        assert_eq!(
            commands(cfg.as_bytes()),
            [["linux", "/vmlinuz", "quiet", "xy"]]
        );
    }
    // not inside single quotes or a comment, and a bare newline still ends an unclosed quote
    assert_eq!(
        commands(b"menuentry a {\n x 'p\\\n y # c \\\n z \"q\n w\n}\n"),
        [vec!["x", "p\\"], vec!["y"], vec!["z", "q"], vec!["w"]]
    );
}

#[test]
fn grub_other_metacharacters_split_words() {
    assert_eq!(
        commands(b"menuentry a {\n a|b&c<d>e '|&<>' f\\|g\n}\n"),
        [["a", "|", "b", "&", "c", "<", "d", ">", "e", "|&<>", "f|g"]]
    );
}

/// An environment block: the signature and `body`.
fn block(body: &[u8]) -> Vec<u8> {
    [ENV_SIGNATURE, body].concat()
}

/// The variables as names and values.
fn pairs<'a>(env: &'a EnvBlock<'_>) -> Vec<(&'a [u8], &'a [u8])> {
    env.variables
        .iter()
        .map(|v| (v.name, v.value.as_ref()))
        .collect()
}

#[test]
fn grub_env() {
    let mut data = block(b"# a comment\nsaved_entry=gnulinux>old\nnext_entry=\nempty=a=b\n");
    let used = data.len();
    data.resize(1024, b'#');
    let env = grub::parse_env(&data).unwrap();
    assert_eq!(
        pairs(&env),
        [
            (&b"saved_entry"[..], &b"gnulinux>old"[..]),
            (b"next_entry", b""),
            (b"empty", b"a=b"),
        ]
    );
    assert_eq!(env.get(b"saved_entry"), Some(&b"gnulinux>old"[..]));
    assert_eq!(env.get(b"next_entry"), Some(&b""[..]));
    assert_eq!(env.get(b"saved"), None);
    assert_eq!(env.padding, Some(1024 - used));
    assert_eq!(env.stopped_at, None);
    // of a repeated name both records are reported, and the last is the one in force
    let data = block(b"a=1\na=2\n");
    let env = grub::parse_env(&data).unwrap();
    assert_eq!(env.variables.len(), 2);
    assert_eq!(env.get(b"a"), Some(&b"2"[..]));
}

#[test]
fn grub_env_header() {
    assert_eq!(ENV_SIGNATURE, b"# GRUB Environment Block\n");
    for data in [
        &b""[..],
        ENV_SIGNATURE,
        b"# GRUB Environment Block\r\na=1\n",
        b"# GRUB environment block\na=1\n",
        b"\n# GRUB Environment Block\na=1\n",
        b"saved_entry=0\n",
    ] {
        assert_eq!(
            grub::parse_env(data),
            Err(EnvError::NotEnvBlock),
            "{data:?}"
        );
    }
    // one byte after the signature is enough, whatever the length
    let env = grub::parse_env(b"# GRUB Environment Block\n#").unwrap();
    assert_eq!((env.variables.len(), env.padding), (0, Some(1)));
}

#[test]
fn grub_env_escapes() {
    // a backslash keeps the next byte, a line feed and a backslash among them; bytes need not be UTF-8
    let data = block(b"a=one\\\ntwo\nb=c:\\\\x\nc=\\q\\#\nd=\xff\x00z\ne=end\\\\\nf=1\n");
    let env = grub::parse_env(&data).unwrap();
    assert_eq!(
        pairs(&env),
        [
            (&b"a"[..], &b"one\ntwo"[..]),
            (b"b", b"c:\\x"),
            (b"c", b"q#"),
            (b"d", b"\xff\x00z"),
            (b"e", b"end\\"),
            (b"f", b"1"),
        ]
    );
    // nothing is unescaped in a name
    let data = block(b"a\\b=1\n");
    assert_eq!(grub::parse_env(&data).unwrap().variables[0].name, b"a\\b");
}

#[test]
fn grub_env_skipped_lines() {
    // `#`, an empty line and a carriage return at the start of a line; a skipped line that ends in a
    // backslash takes the next one with it
    let data = block(b"\n#x=1\n\r y=2\n# c \\\nhidden=3\nshown=4\r\n # =5\n");
    let env = grub::parse_env(&data).unwrap();
    assert_eq!(
        pairs(&env),
        [(&b"shown"[..], &b"4\r"[..]), (b" # ", b"5")],
        "only the first byte of a line makes it a comment; a carriage return stays in the value"
    );
}

#[test]
fn grub_env_damaged_records() {
    // a line with no `=` is the start of the next name
    let data = block(b"junk\n#more\na=1\n");
    let env = grub::parse_env(&data).unwrap();
    assert_eq!(pairs(&env), [(&b"junk\n#more\na"[..], &b"1"[..])]);
    assert_eq!(env.stopped_at, None);
    // no `=` at all, no line feed, and a backslash that takes the last line feed or nothing
    for tail in [&b"broken\n"[..], b"b=2", b"b=", b"b", b"b=2\\\n", b"b=2\\"] {
        let data = block(&[b"a=1\n", tail].concat());
        let env = grub::parse_env(&data).unwrap();
        assert_eq!(pairs(&env), [(&b"a"[..], &b"1"[..])], "{tail:?}");
        assert_eq!(env.stopped_at, Some(ENV_SIGNATURE.len() + 4), "{tail:?}");
    }
}

#[test]
fn grub_env_padding() {
    let padding = |body: &[u8]| grub::parse_env(&block(body)).unwrap().padding;
    assert_eq!(padding(b"a=1\n"), Some(0));
    assert_eq!(padding(b"a=1\n###"), Some(3));
    assert_eq!(padding(b"###"), Some(3), "the signature's line feed");
    assert_eq!(padding(b"a=1###"), None);
    assert_eq!(padding(b"a=1\n##\n#x"), None);
    // `#` at the end of a value is the value's
    let data = block(b"a=##\n#");
    let env = grub::parse_env(&data).unwrap();
    assert_eq!((env.get(b"a"), env.padding), (Some(&b"##"[..]), Some(1)));
}

#[test]
fn grub_cfg_braceless_entry_takes_no_later_block() {
    for cfg in [
        &b"menuentry a\nfunction f {\n linux /x\n}\n"[..],
        b"menuentry a\nmenuentry b {\n}\nfunction f {\n linux /x\n}\n",
    ] {
        let c = grub::scan(cfg).unwrap();
        assert!(c.entries.iter().all(|e| e.commands.is_empty()));
    }
    let c = grub::scan(b"submenu s\necho\nfunction f {\n menuentry c {\n }\n}\n").unwrap();
    assert_eq!(c.entries[1].submenu_depth, 0);
    let c = grub::scan(b"menuentry a\n# why\n\n{\n linux /x\n}\n").unwrap();
    assert_eq!(
        c.entries[0].commands.len(),
        1,
        "a brace on a later line still counts"
    );
}

#[test]
fn grub_cfg_users_value_is_not_the_title() {
    let c = grub::scan(b"menuentry --users admin t {\n}\n").unwrap();
    assert_eq!(c.entries[0].title, "t");
}

#[test]
fn grub_cfg_trailing_backslash_adds_no_word() {
    let c = grub::scan(b"menuentry a {\n x \\").unwrap();
    assert_eq!(c.entries[0].commands[0].args.len(), 0);
}

#[test]
fn grub_cfg_submenu_records_its_own_commands() {
    let c = grub::scan(b"submenu s {\n set x=1\n menuentry m {\n  linux /k\n }\n insmod foo\n}\n")
        .unwrap();
    let names: Vec<_> = c.entries[0]
        .commands
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, ["set", "insmod"]);
    assert_eq!(c.entries[1].commands.len(), 1);
    assert_eq!(c.settings.len(), 0, "not top level");
}
