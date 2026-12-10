//! Our YAML, without fields that only repeat their defaults.

use runnet_config::{Config, Group, Node, RuleSetConfig};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_yaml_ng::{Mapping, Value};

pub fn export(cfg: &Config) -> String {
    let mut v = to_value(cfg);
    let m = v.as_mapping_mut().unwrap();

    let mut nodes = take(m, "nodes");
    for n in seq_mut(&mut nodes) {
        prune::<Node>(n, &["name", "type"]);
    }
    let mut groups = take(m, "groups");
    for g in seq_mut(&mut groups) {
        prune::<Group>(g, &["name", "type", "use"]);
    }
    let rules = take(m, "rules");
    let mut rule_sets = take(m, "rule-sets");
    if let Some(rs) = rule_sets.as_mapping_mut() {
        for (_, r) in rs.iter_mut() {
            prune::<RuleSetConfig>(r, &[]);
        }
    }

    // Remaining sections: drop what equals the default of the whole config.
    let mut rest = Value::Mapping(m.clone());
    prune::<Config>(&mut rest, &["version"]);
    let mut out = rest.as_mapping().cloned().unwrap_or_default();
    out.insert("version".into(), Value::from(runnet_config::CURRENT_VERSION));
    for (k, val) in [("nodes", nodes), ("groups", groups), ("rule-sets", rule_sets), ("rules", rules)] {
        if !is_empty(&val) {
            out.insert(k.into(), val);
        }
    }
    // Stable order: version first, then the usual section order.
    let order = ["version", "general", "tun", "dns", "sniff", "api", "nodes", "groups", "rule-sets", "geoip", "rules"];
    let mut sorted = Mapping::new();
    for k in order {
        if let Some(v) = out.remove(k) {
            sorted.insert(k.into(), v);
        }
    }
    for (k, v) in out {
        sorted.insert(k, v);
    }
    let body = serde_yaml_ng::to_string(&Value::Mapping(sorted)).unwrap();
    format!("# runnet config (converted by `runnet convert`)\n{body}")
}

fn to_value<T: Serialize>(t: &T) -> Value {
    serde_yaml_ng::to_value(t).unwrap()
}

fn take(m: &mut Mapping, k: &str) -> Value {
    m.remove(k).unwrap_or(Value::Null)
}

fn seq_mut(v: &mut Value) -> impl Iterator<Item = &mut Value> {
    v.as_sequence_mut().into_iter().flatten()
}

fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Sequence(s) => s.is_empty(),
        Value::Mapping(m) => m.is_empty(),
        _ => false,
    }
}

/// Same meaning after a parse round trip?
fn same<T: DeserializeOwned + Serialize>(a: &Value, b: &Value) -> bool {
    match (serde_yaml_ng::from_value::<T>(a.clone()), serde_yaml_ng::from_value::<T>(b.clone())) {
        (Ok(x), Ok(y)) => to_value(&x) == to_value(&y),
        _ => false,
    }
}

/// Removes every key (at any depth, also inside list items) whose removal
/// keeps `T` the same. Keys in `keep` stay at the top level.
fn prune<T: DeserializeOwned + Serialize>(v: &mut Value, keep: &[&str]) {
    let orig = v.clone();
    walk::<T>(v, &orig, &mut vec![], keep);
}

#[derive(Clone)]
enum Seg {
    Key(Value),
    Idx(usize),
}

fn walk<T: DeserializeOwned + Serialize>(root: &mut Value, orig: &Value, path: &mut Vec<Seg>, keep: &[&str]) {
    let here = get(root, path).cloned();
    match here {
        Some(Value::Mapping(m)) => {
            for k in m.keys().cloned().collect::<Vec<_>>() {
                if path.is_empty() && k.as_str().is_some_and(|s| keep.contains(&s)) {
                    continue;
                }
                let mut trial = root.clone();
                if let Some(Value::Mapping(tm)) = get_mut(&mut trial, path) {
                    tm.remove(&k);
                }
                if same::<T>(&trial, orig) {
                    *root = trial;
                    continue;
                }
                path.push(Seg::Key(k));
                walk::<T>(root, orig, path, keep);
                path.pop();
            }
        }
        Some(Value::Sequence(items)) => {
            for i in 0..items.len() {
                path.push(Seg::Idx(i));
                walk::<T>(root, orig, path, keep);
                path.pop();
            }
        }
        _ => {}
    }
}

fn get<'a>(v: &'a Value, path: &[Seg]) -> Option<&'a Value> {
    path.iter().try_fold(v, |v, s| match s {
        Seg::Key(k) => v.as_mapping()?.get(k),
        Seg::Idx(i) => v.as_sequence()?.get(*i),
    })
}

fn get_mut<'a>(v: &'a mut Value, path: &[Seg]) -> Option<&'a mut Value> {
    path.iter().try_fold(v, |v, s| match s {
        Seg::Key(k) => v.as_mapping_mut()?.get_mut(k),
        Seg::Idx(i) => v.as_sequence_mut()?.get_mut(*i),
    })
}
