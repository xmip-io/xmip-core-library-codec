//! What Canonical XML 1.0 (section 2.3) escapes, and Exclusive Canonical XML
//! with it: not what [`super::escape`] does, whose text need only be read
//! back, but one spelling, since a signature is over the bytes.

/// `text` appended to `out` as an element's text.
pub fn text(text: &str, out: &mut String) {
    const ESCAPED: [(char, &str); 4] = [
        ('&', "&amp;"),
        ('<', "&lt;"),
        ('>', "&gt;"),
        ('\r', "&#xD;"),
    ];
    escaped(text, &ESCAPED, out);
}

/// `value` appended to `out` as an attribute's value, between double quotes.
pub fn attribute(value: &str, out: &mut String) {
    const ESCAPED: [(char, &str); 6] = [
        ('&', "&amp;"),
        ('<', "&lt;"),
        ('"', "&quot;"),
        ('\t', "&#x9;"),
        ('\n', "&#xA;"),
        ('\r', "&#xD;"),
    ];
    escaped(value, &ESCAPED, out);
}

fn escaped(text: &str, escapes: &[(char, &str)], out: &mut String) {
    for character in text.chars() {
        match escapes.iter().find(|(from, _)| *from == character) {
            Some((_, to)) => out.push_str(to),
            None => out.push(character),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn text_and_an_attribute_each_escape_their_own() {
        let mut out = String::new();
        super::text("a<b>&\"\t\n\r", &mut out);
        assert_eq!(out, "a&lt;b&gt;&amp;\"\t\n&#xD;");
        out.clear();
        super::attribute("a<b>&\"\t\n\r", &mut out);
        assert_eq!(out, "a&lt;b>&amp;&quot;&#x9;&#xA;&#xD;");
    }
}
