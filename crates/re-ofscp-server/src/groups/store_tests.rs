//! Unit tests of the group store's pure helpers.

use std::cell::Cell;

use super::*;

/// `read_whole` over `n` rows starting at `first`: the rows it returned
/// and how many reads it took.
async fn whole(n: usize, first: usize) -> (usize, usize) {
    let reads = Cell::new(0);
    let rows = read_whole(first, |cap| {
        reads.set(reads.get() + 1);
        async move { Ok::<_, DbError>((0..n.min(cap)).collect::<Vec<_>>()) }
    })
    .await
    .unwrap();
    (rows.len(), reads.get())
}

#[tokio::test]
async fn a_whole_read_returns_every_row_however_many() {
    assert_eq!(whole(0, 101).await, (0, 1));
    assert_eq!(whole(100, 101).await, (100, 1));
    // Exactly the cap: the full read may hide more, so read again.
    assert_eq!(whole(101, 101).await, (101, 2));
    assert_eq!(whole(102, 101).await, (102, 2));
    assert_eq!(whole(1_000, 101).await, (1_000, 5));
    assert_eq!(whole(3, 0).await, (3, 3));
}
