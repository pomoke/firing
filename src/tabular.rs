use anyhow::Result;
use std::{
    array,
    fmt::{Debug, Display, Write, write},
    mem::swap,
};

#[derive(Debug)]
pub struct Table<const N: usize> {
    /// Title, min alignment value
    header: [(String, usize); N],
    rows: Vec<[Element; N]>,
}

pub enum Element {
    Int(i32),
    Float(f64),
    String(String),
    Lazy(Box<dyn FnOnce() -> String>),
    Empty,
}

impl Element {
    pub fn move_eval(self) -> Self {
        match self {
            Element::Lazy(func) => {
                let str = func();
                Self::String(str)
            }
            _ => self,
        }
    }

    pub fn eval(&mut self) {
        match self {
            Element::Lazy(_) => {
                let mut other = Element::Empty;
                swap(self, &mut other);
                match other {
                    Element::Lazy(f) => {
                        let s = f();
                        *self = Element::String(s);
                    }
                    _ => {}
                }
            }
            _ => (),
        }
    }
}

impl Debug for Element {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Element::Int(v) => {
                write!(f, "int {}", v)
            }
            Element::Float(v) => {
                write!(f, "float {}", v)
            }
            Element::String(v) => {
                write!(f, "string `{}`", v)
            }
            Element::Lazy(_) => {
                write!(f, "closure <opaque>")
            }
            Element::Empty => {
                write!(f, "((empty))")
            }
        }
    }
}

impl Display for Element {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Element::Int(v) => {
                write!(f, "{}", v)
            }
            Element::Float(v) => {
                write!(f, "{:.1}", v)
            }
            Element::String(v) => {
                write!(f, "{}", v)
            }
            Element::Lazy(_) => {
                write!(f, "<closure>")
            }
            Element::Empty => {
                write!(f, "")
            }
        }
    }
}

impl<const N: usize> Table<N> {
    pub fn new(header: [(String, usize); N]) -> Self {
        Self {
            header,
            rows: vec![],
        }
    }

    pub fn push(&mut self, value: [Element; N]) {
        self.rows.push(value);
    }

    pub fn format(&mut self, cols: Option<usize>) -> String {
        let cols = cols.unwrap_or(N);
        self.rows
            .iter_mut()
            .for_each(|x| x.iter_mut().take(cols).for_each(|y| y.eval()));

        let alignment = self.rows.iter().fold(
            array::from_fn(|i| self.header[i].1),
            |mut align: [usize; N], x| {
                for i in 0..N {
                    align[i] = align[i].max(x[i].to_string().len())
                }
                align
            },
        );

        vec![array::from_fn(|i| {
            Element::String(self.header[i].0.clone())
        })]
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
