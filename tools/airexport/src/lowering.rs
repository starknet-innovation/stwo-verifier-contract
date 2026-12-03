//! Lowers a component's symbolic constraints (stwo's `ExprEvaluator`) to a flat op list.
//! Shared, as source, by `tools/airexport` and `tools/circuitexport`, which pin different stwo
//! revisions.
//!
//! Each op produces one QM31 register (its index in the list), except `constraint`, which folds a
//! register into the composition sum: `sum = sum * random_coeff + value`.
//! Ops: ["col", tree, column, offset] (tree 1 = trace, 2 = interaction), ["const", a, b, c, d],
//! ["param", kind, arg], ["add"|"sub"|"mul", r, r], ["neg"|"inv", r], ["secure", r, r, r, r],
//! ["constraint", r].
use std::collections::HashMap;

use serde_json::{json, Value};
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::QM31;
use stwo_constraint_framework::expr::{BaseExpr, ExprEvaluator, ExtExpr};
use stwo_constraint_framework::{FrameworkEval, InfoEvaluator};

#[derive(Hash, PartialEq, Eq, Clone)]
enum Key {
    Col(usize, usize, isize),
    Const(u32, u32, u32, u32),
    Param(String, String),
    Bin(&'static str, usize, usize),
    Un(&'static str, usize),
    Secure(usize, usize, usize, usize),
}

struct Lowering<'a> {
    ev: &'a ExprEvaluator,
    ops: Vec<Value>,
    memo: HashMap<Key, usize>,
    intermediates: HashMap<String, usize>,
    sentinels: HashMap<u32, &'static str>,
    lg: u32,
}

impl Lowering<'_> {
    fn emit(&mut self, key: Key, op: Value) -> usize {
        if let Some(r) = self.memo.get(&key) {
            return *r;
        }
        let r = self.ops.len();
        self.ops.push(op);
        self.memo.insert(key, r);
        r
    }

    fn konst(&mut self, a: u32, b: u32, c: u32, d: u32) -> usize {
        if b == 0 && c == 0 && d == 0 {
            if let Some(name) = self.sentinels.get(&a) {
                let name = name.to_string();
                return self.param("claim", &name);
            }
        }
        for v in [a, b, c, d] {
            assert!(!self.sentinels.contains_key(&v), "sentinel {v} inside a non-base constant");
        }
        self.emit(Key::Const(a, b, c, d), json!(["const", a, b, c, d]))
    }

    fn param(&mut self, kind: &str, arg: &str) -> usize {
        self.emit(Key::Param(kind.into(), arg.into()), json!(["param", kind, arg]))
    }

    fn named(&mut self, name: &str) -> usize {
        if let Some(r) = self.intermediates.get(name) {
            return *r;
        }
        if let Some(e) = self.ev.intermediates.get(name) {
            let r = self.base(&e.clone());
            self.intermediates.insert(name.into(), r);
            return r;
        }
        if let Some(e) = self.ev.ext_intermediates.get(name) {
            let r = self.ext(&e.clone());
            self.intermediates.insert(name.into(), r);
            return r;
        }
        if let Some(k) = name.strip_prefix("CommonLookupElements_alpha") {
            return self.param("alpha", k);
        }
        match name {
            "CommonLookupElements_z" => self.param("z", ""),
            "claimed_sum" => self.param("claimed_sum", ""),
            "column_size" => self.param("column_size", ""),
            _ => {
                let sent = format!("seq_{}", self.lg);
                if name == sent {
                    self.param("seq_log_size", "")
                } else {
                    self.param("preprocessed", name)
                }
            }
        }
    }

    fn base(&mut self, e: &BaseExpr) -> usize {
        match e {
            BaseExpr::Col(c) => {
                let (i, idx, off) = col_parts(c);
                self.emit(Key::Col(i, idx, off), json!(["col", i, idx, off]))
            }
            BaseExpr::Const(m) => self.konst(m.0, 0, 0, 0),
            BaseExpr::Param(n) => self.named(n),
            BaseExpr::Add(a, b) => self.bin("add", |s| s.base(a), |s| s.base(b)),
            BaseExpr::Sub(a, b) => self.bin("sub", |s| s.base(a), |s| s.base(b)),
            BaseExpr::Mul(a, b) => self.bin("mul", |s| s.base(a), |s| s.base(b)),
            BaseExpr::Neg(a) => {
                let r = self.base(a);
                self.emit(Key::Un("neg", r), json!(["neg", r]))
            }
            BaseExpr::Inv(a) => {
                let r = self.base(a);
                self.emit(Key::Un("inv", r), json!(["inv", r]))
            }
        }
    }

    fn ext(&mut self, e: &ExtExpr) -> usize {
        match e {
            ExtExpr::SecureCol(cs) => {
                // A secure column whose last three coordinates are zero is just its first one.
                if cs[1..].iter().all(|c| matches!(**c, BaseExpr::Const(m) if m == M31::from(0))) {
                    return self.base(&cs[0]);
                }
                let [a, b, c, d] = [
                    self.base(&cs[0]),
                    self.base(&cs[1]),
                    self.base(&cs[2]),
                    self.base(&cs[3]),
                ];
                self.emit(Key::Secure(a, b, c, d), json!(["secure", a, b, c, d]))
            }
            ExtExpr::Const(q) => {
                let QM31(c0, c1) = *q;
                self.konst(c0.0 .0, c0.1 .0, c1.0 .0, c1.1 .0)
            }
            ExtExpr::Param(n) => self.named(n),
            ExtExpr::Add(a, b) => self.bin("add", |s| s.ext(a), |s| s.ext(b)),
            ExtExpr::Sub(a, b) => self.bin("sub", |s| s.ext(a), |s| s.ext(b)),
            ExtExpr::Mul(a, b) => self.bin("mul", |s| s.ext(a), |s| s.ext(b)),
            ExtExpr::Neg(a) => {
                let r = self.ext(a);
                self.emit(Key::Un("neg", r), json!(["neg", r]))
            }
        }
    }

    fn bin(
        &mut self,
        op: &'static str,
        a: impl FnOnce(&mut Self) -> usize,
        b: impl FnOnce(&mut Self) -> usize,
    ) -> usize {
        let ra = a(self);
        let rb = b(self);
        self.emit(Key::Bin(op, ra, rb), json!([op, ra, rb]))
    }
}

fn col_parts(c: &stwo_constraint_framework::expr::ColumnExpr) -> (usize, usize, isize) {
    // ColumnExpr fields are private; parse its Debug form `ColumnExpr { interaction, idx, offset }`.
    let s = format!("{c:?}");
    let num = |field: &str| -> isize {
        let start = s.find(&format!("{field}: ")).unwrap() + field.len() + 2;
        let rest = &s[start..];
        let end = rest.find(|ch: char| ch == ',' || ch == ' ' || ch == '}').unwrap();
        rest[..end].parse().unwrap()
    };
    (num("interaction") as usize, num("idx") as usize, num("offset"))
}

/// Exports one component. `sentinels` maps sentinel constants to claim parameter names; `lg` is
/// the sentinel log size the component was built with.
pub fn export<E: FrameworkEval>(
    name: &str,
    eval: &E,
    lg: u32,
    sentinels: HashMap<u32, &'static str>,
) -> Value {
    let info = eval.evaluate(InfoEvaluator::new(eval.log_size(), vec![], QM31::default()));
    let ev = eval.evaluate(ExprEvaluator::new());
    assert_eq!(ev.constraints.len(), info.n_constraints, "{name}: constraint count mismatch");
    let mut l = Lowering {
        ev: &ev,
        ops: vec![],
        memo: HashMap::new(),
        intermediates: HashMap::new(),
        sentinels,
        lg,
    };
    for c in ev.constraints.clone() {
        let r = l.ext(&c);
        l.ops.push(json!(["constraint", r]));
    }
    let pp: Vec<String> = info.preprocessed_columns.iter().map(|id| id.id.clone()).collect();
    json!({
        "name": name,
        "trace_offsets": info.mask_offsets[1],
        "interaction_offsets": info.mask_offsets[2],
        "preprocessed_columns": pp,
        "n_constraints": ev.constraints.len(),
        "ops": l.ops,
    })
}
