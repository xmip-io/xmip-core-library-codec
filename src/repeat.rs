//! What is given twice where it may be given once: an element's attributes,
//! a header's fields, an object's members.
//!
//! How many there are is the sender's to choose, so each is looked at once
//! however many are given. A few are compared with one another, which costs
//! no allocation; more go through a set.

use core::hash::Hash;
use std::collections::HashSet;

/// How many are compared with one another rather than through a set.
const FEW: usize = 16;

/// Where the first of `items` lies that equals one before it, counted from
/// zero; `None` where each is given once.
#[must_use]
pub fn repeated<T: Eq + Hash>(
    mut items: impl ExactSizeIterator<Item = T> + Clone,
) -> Option<usize> {
    if items.len() <= FEW {
        let before = items.clone();
        return items
            .enumerate()
            .find(|(at, item)| before.clone().take(*at).any(|other| other == *item))
            .map(|(at, _)| at);
    }
    let mut given = HashSet::with_capacity(items.len());
    items.position(|item| !given.insert(item))
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use super::*;

    #[test]
    fn the_first_given_again_is_found_among_few_and_many() {
        assert_eq!(repeated(["a", "b", "a", "b"].into_iter()), Some(2));
        assert_eq!(repeated(["a", "b"].into_iter()), None);
        assert_eq!(repeated([""; 0].into_iter()), None);
        let many = |at: usize| if at == 90 { 7 } else { at };
        assert_eq!(repeated((0..100).map(many)), Some(90));
        assert_eq!(repeated(0..100_u32), None);
    }

    #[test]
    fn each_of_many_is_looked_at_once() {
        let looked = Cell::new(0_usize);
        let items = (0..100_000_u32).inspect(|_| looked.set(looked.get() + 1));
        assert_eq!(repeated(items), None);
        assert_eq!(looked.get(), 100_000);
    }
}
