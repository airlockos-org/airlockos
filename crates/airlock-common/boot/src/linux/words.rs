//! Tokenize the raw kernel command line. The proof relates inserting a separating
//! space in the emitted text to concatenating the two decoded word sequences.

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use vstd::prelude::*;

verus! {

broadcast use vstd::seq_lib::group_seq_properties;

pub(super) open spec fn separator(c: char) -> bool {
    c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\x0c'
}

pub(super) fn is_separator(c: char) -> (out: bool)
    ensures
        out == separator(c),
{
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c')
}

spec fn finish(done: Seq<Seq<char>>, word: Seq<char>) -> Seq<Seq<char>> {
    if word.len() == 0 {
        done
    } else {
        done.push(word)
    }
}

pub(super) closed spec fn lex(s: Seq<char>) -> (Seq<Seq<char>>, Seq<char>)
    decreases s.len(),
{
    if s.len() == 0 {
        (seq![], seq![])
    } else {
        let (done, word) = lex(s.drop_last());
        if separator(s.last()) {
            (finish(done, word), seq![])
        } else {
            (done, word.push(s.last()))
        }
    }
}

/// All words, including arguments passed through to init after a standalone "--".
pub(super) closed spec fn words(s: Seq<char>) -> Seq<Seq<char>> {
    let (done, word) = lex(s);
    finish(done, word)
}

pub(super) fn tokenize(s: &str) -> (out: Vec<String>)
    ensures
        out.deep_view() == words(s@),
{
    let mut done = Vec::new();
    let mut word = String::new();
    for c in iter: s.chars()
        invariant
            (done.deep_view(), word@) == lex(s@.take(iter.index@)),
    {
        proof {
            let next = s@.take(iter.index@ + 1);
            assert(next.drop_last() =~= s@.take(iter.index@));
            assert(next.last() == c);
        }
        if is_separator(c) {
            if !word.is_empty() {
                done.push(word);
                word = String::new();
            }
        } else {
            word.push(c);
        }
    }
    assert(s@.take(s@.len() as int) =~= s@);
    assert((done.deep_view(), word@) == lex(s@));
    if !word.is_empty() {
        done.push(word);
    }
    done
}

proof fn after_space(left: Seq<char>, right: Seq<char>)
    ensures
        lex(left + seq![' '] + right) == (words(left) + lex(right).0, lex(right).1),
    decreases right.len(),
{
    let text = left + seq![' '] + right;
    if right.len() == 0 {
        assert(text.drop_last() =~= left);
    } else {
        after_space(left, right.drop_last());
        assert(text.drop_last() =~= left + seq![' '] + right.drop_last());
        assert(text.last() == right.last());
        let (done, word) = lex(right.drop_last());
        assert((words(left) + done).push(word) =~= words(left) + done.push(word));
    }
}

/// The separator isolates both inputs even when one already contains whitespace.
pub(super) fn join(left: &str, right: &str) -> (out: String)
    ensures
        words(out@) == words(left@) + words(right@),
{
    let mut out = left.to_owned();
    out.push(' ');
    out.push_str(right);
    proof {
        assert(out@ =~= left@ + seq![' '] + right@);
        after_space(left@, right@);
        let (done, word) = lex(right@);
        assert((words(left@) + done).push(word) =~= words(left@) + done.push(word));
    }
    out
}

pub(super) open spec fn unbroken(s: Seq<char>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> !separator(#[trigger] s[i])
}

pub(super) proof fn single(s: Seq<char>)
    requires
        unbroken(s),
    ensures
        lex(s) == (seq![], s),
        words(s) == (if s.len() > 0 {
            seq![s]
        } else {
            seq![]
        }),
    decreases s.len(),
{
    if s.len() > 0 {
        single(s.drop_last());
        assert(!separator(s[s.len() - 1]));
        assert(s.drop_last().push(s.last()) =~= s);
    }
}

} // verus!
