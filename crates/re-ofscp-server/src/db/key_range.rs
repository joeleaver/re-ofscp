//! Reading every row a filter matches, when there may be more than one
//! query should return, without relying on an order rhypedb does not
//! promise.
//!
//! rhypedb has no `.order`, and the order of a filter's results is
//! unspecified (its `queries.md`), so offset paging can skip or repeat
//! rows. Instead the rows are split by a key that is unique among them, in
//! ranges `(after, through]` of that key: a range is read whole in one
//! query, so it is one snapshot, and a range that comes back fuller than a
//! page is narrowed at the middle key read and read again. A row whose key
//! does not change lies in exactly one range, so it is read exactly once,
//! whatever else changes while the ranges are read. (The same walk as
//! `Messages::number_all` over open channel logs.)

use std::future::Future;

use super::DbError;

/// Every row `read` finds, reading at most `page + 1` rows a query.
///
/// `read(after, through, limit)` must return up to `limit` of the rows
/// whose key is greater than `after` and, when `through` is `Some`, at most
/// `through` (in any order); `key` gives a row's key, which must be unique
/// among the rows read and never the empty string. `page` must be at least
/// 2, so a narrowed range always shrinks.
pub async fn read_all<R, K, F, Fut>(page: usize, key: K, mut read: F) -> Result<Vec<R>, DbError>
where
    K: Fn(&R) -> &str,
    F: FnMut(String, Option<String>, u64) -> Fut,
    Fut: Future<Output = Result<Vec<R>, DbError>>,
{
    let mut ranges = Ranges::new(page, key, &mut read);
    let mut out = Vec::new();
    while let Some(rows) = ranges.next().await? {
        out.extend(rows);
    }
    Ok(out)
}

/// Every row `read` finds, as [`read_all`] finds them, handed to `sink`
/// one range at a time instead of collected: a caller that keeps only some
/// of the rows holds at most `page + 1` of them at once (plus the range
/// bounds still to read, one per halving), however many match. `read`,
/// `key` and `page` are as for [`read_all`].
pub async fn for_each<R, K, F, Fut, S>(
    page: usize,
    key: K,
    mut read: F,
    mut sink: S,
) -> Result<(), DbError>
where
    K: Fn(&R) -> &str,
    F: FnMut(String, Option<String>, u64) -> Fut,
    Fut: Future<Output = Result<Vec<R>, DbError>>,
    S: FnMut(Vec<R>),
{
    let mut ranges = Ranges::new(page, key, &mut read);
    while let Some(rows) = ranges.next().await? {
        sink(rows);
    }
    Ok(())
}

/// The same walk as [`read_all`], a range at a time, for a caller that
/// handles each range's rows before reading the next rather than holding
/// them all. It holds its `key` and `read`, so every range is read the
/// same way.
pub struct Ranges<K, F> {
    page: usize,
    key: K,
    read: F,
    after: String,
    through: Option<String>,
    /// Upper bounds narrowed away, the innermost last; `None` is no bound.
    bounds: Vec<Option<String>>,
    done: bool,
}

impl<K, F> Ranges<K, F> {
    /// A walk from the start, reading at most `page + 1` rows a query
    /// (`page` at least 2, so a narrowed range always shrinks). `key` and
    /// `read` are as for [`read_all`].
    pub fn new<R, Fut>(page: usize, key: K, read: F) -> Self
    where
        // Bounded here, not only on `next`, so a closure passed in is
        // typed for rows of any lifetime.
        K: Fn(&R) -> &str,
        F: FnMut(String, Option<String>, u64) -> Fut,
        Fut: Future<Output = Result<Vec<R>, DbError>>,
    {
        Self {
            page: page.max(2),
            key,
            read,
            after: String::new(),
            through: None,
            bounds: Vec::new(),
            done: false,
        }
    }

    /// The rows of the next range, at most `page` of them (possibly none),
    /// or `None` once every range has been read.
    pub async fn next<R, Fut>(&mut self) -> Result<Option<Vec<R>>, DbError>
    where
        K: Fn(&R) -> &str,
        F: FnMut(String, Option<String>, u64) -> Fut,
        Fut: Future<Output = Result<Vec<R>, DbError>>,
    {
        if self.done {
            return Ok(None);
        }
        loop {
            let rows = (self.read)(
                self.after.clone(),
                self.through.clone(),
                self.page as u64 + 1,
            )
            .await?;
            if rows.len() > self.page {
                let mut keys: Vec<&str> = rows.iter().map(&self.key).collect();
                keys.sort_unstable();
                // At least half of what was read lies above the new bound,
                // and at least one key at or below it, so both halves
                // shrink.
                let middle = keys[keys.len() / 2 - 1].to_owned();
                self.bounds.push(self.through.replace(middle));
                continue;
            }
            match self.through.take() {
                None => self.done = true,
                Some(read_through) => {
                    self.after = read_through;
                    self.through = self.bounds.pop().flatten();
                }
            }
            return Ok(Some(rows));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;

    use super::*;

    /// A fake table answering in a scrambled order, as rhypedb may.
    fn reader(
        rows: &RefCell<BTreeSet<String>>,
        queries: &RefCell<usize>,
    ) -> impl FnMut(String, Option<String>, u64) -> std::future::Ready<Result<Vec<String>, DbError>>
    {
        move |after, through, limit| {
            *queries.borrow_mut() += 1;
            let mut found: Vec<String> = rows
                .borrow()
                .iter()
                .filter(|k| **k > after && through.as_ref().is_none_or(|t| *k <= t))
                .cloned()
                .collect();
            // Reverse, then interleave: anything but key order.
            found.reverse();
            let (even, odd): (Vec<_>, Vec<_>) =
                found.into_iter().enumerate().partition(|(i, _)| i % 2 == 0);
            let mut scrambled: Vec<String> = odd.into_iter().chain(even).map(|(_, k)| k).collect();
            scrambled.truncate(limit as usize);
            std::future::ready(Ok(scrambled))
        }
    }

    fn run<T>(f: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn every_row_is_read_exactly_once_across_many_pages() {
        let keys: BTreeSet<String> = (0..537).map(|i| format!("user{i:04}")).collect();
        let rows = RefCell::new(keys.clone());
        let queries = RefCell::new(0);
        let got = run(read_all(
            10,
            |k: &String| k.as_str(),
            reader(&rows, &queries),
        ))
        .unwrap();
        assert_eq!(got.len(), keys.len());
        assert_eq!(got.into_iter().collect::<BTreeSet<_>>(), keys);
        // Narrowing halves a range each time: far fewer than one query per row.
        assert!(*queries.borrow() < 300, "{} queries", queries.borrow());
    }

    #[test]
    fn for_each_hands_over_every_row_at_most_a_page_at_a_time() {
        let keys: BTreeSet<String> = (0..537).map(|i| format!("user{i:04}")).collect();
        let rows = RefCell::new(keys.clone());
        let queries = RefCell::new(0);
        let mut seen = Vec::new();
        let mut largest = 0;
        run(for_each(
            10,
            |k: &String| k.as_str(),
            reader(&rows, &queries),
            |range| {
                largest = largest.max(range.len());
                seen.extend(range);
            },
        ))
        .unwrap();
        assert_eq!(seen.len(), keys.len());
        assert_eq!(seen.into_iter().collect::<BTreeSet<_>>(), keys);
        assert!(largest <= 10, "a range of {largest} rows");
    }

    #[test]
    fn ranges_hand_over_every_row_once_a_page_at_a_time() {
        let keys: BTreeSet<String> = (0..137).map(|i| format!("row{i:03}")).collect();
        let rows = RefCell::new(keys.clone());
        let queries = RefCell::new(0);
        let mut read = reader(&rows, &queries);
        let mut ranges = Ranges::new(10, |k: &String| k.as_str(), &mut read);
        let mut got = Vec::new();
        run(async {
            while let Some(page) = ranges.next().await? {
                assert!(page.len() <= 10, "{} rows in one range", page.len());
                got.extend(page);
            }
            Ok::<_, DbError>(())
        })
        .unwrap();
        assert_eq!(got.len(), keys.len());
        assert_eq!(got.into_iter().collect::<BTreeSet<_>>(), keys);
        // Finished: nothing more is read.
        let before = *queries.borrow();
        assert!(run(ranges.next()).unwrap().is_none());
        assert_eq!(*queries.borrow(), before);
    }

    #[test]
    fn a_page_or_less_is_one_query() {
        for n in [0, 1, 10] {
            let rows = RefCell::new((0..n).map(|i| format!("k{i:02}")).collect());
            let queries = RefCell::new(0);
            let got = run(read_all(
                10,
                |k: &String| k.as_str(),
                reader(&rows, &queries),
            ))
            .unwrap();
            assert_eq!(got.len(), n);
            assert_eq!(*queries.borrow(), 1);
        }
    }

    #[test]
    fn rows_that_stay_put_are_read_despite_others_changing_meanwhile() {
        let rows = RefCell::new(
            (0..100)
                .map(|i| format!("k{i:03}"))
                .collect::<BTreeSet<_>>(),
        );
        let queries = RefCell::new(0);
        let mut inner = reader(&rows, &queries);
        let mut calls = 0;
        // Between queries, a low row goes and a new one arrives: an offset
        // walk would shift the bystanders across a page boundary.
        let churn = |after: String, through: Option<String>, limit: u64| {
            calls += 1;
            {
                let mut r = rows.borrow_mut();
                r.remove(&format!("k{calls:03}"));
                r.insert(format!("a{calls:03}"));
            }
            inner(after, through, limit)
        };
        let got: BTreeSet<String> = run(read_all(7, |k: &String| k.as_str(), churn))
            .unwrap()
            .into_iter()
            .collect();
        // Every row that was there throughout was read.
        for i in (calls + 1)..100 {
            assert!(got.contains(&format!("k{i:03}")), "k{i:03} missing");
        }
    }
}
