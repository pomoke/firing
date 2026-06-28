use anyhow::Result;
use std::{array, fmt::Write};

#[derive(Debug, Clone)]
pub struct Table<const N: usize> {
    /// Title, min alignment value
    header: [(String, usize); N],
    rows: Vec<[String; N]>,
}

impl<const N: usize> Table<N> {
    pub fn new(header: [(String, usize); N]) -> Self {
        Self {
            header,
            rows: vec![],
        }
    }

    pub fn push(&mut self, value: [String; N]) {
        self.rows.push(value);
    }

    pub fn format(&self, cols: Option<usize>) -> String {
        let cols = cols.unwrap_or(N);
        let alignment = self.rows.iter().fold(
            array::from_fn(|i| self.header[i].1),
            |mut align: [usize; N], x| {
                for i in 0..N {
                    align[i] = align[i].max(x[i].len())
                }
                align
            },
        );

        vec![array::from_fn(|i| self.header[i].0.clone())]
            .iter()
            .chain(self.rows.iter())
            .map(|x| {
                let line: Vec<_> = x
                    .iter()
                    .take(cols)
                    .enumerate()
                    .map(|(i, x)| format!("{:<width$}", x, width = alignment[i]))
                    .collect();
                line.join("\t")
            })
            .map(|x| format!("{}\n", x))
            .collect::<Vec<_>>()
            .join("")
    }
}
