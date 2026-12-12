use serde_json::{json, Value};
pub fn trace(rings: usize, steps: usize, run: usize, fate: &str) -> Value {
    let mut nodes = vec![];
    let mut links = vec![];
    let mut outposts = vec![];
    for name in ["signer-a", "signer-b", "freeze-lease", "unsigned-report"] {
        outposts.push(json!({"id":name,"label":name,"library":if name=="unsigned-report"{"quarantine"}else{"release"}}));
    }
    for i in 0..steps {
        let kind = if i == 0 {
            "Root"
        } else if i % 24 == 0 {
            "Split"
        } else {
            "Auto"
        };
        let phase = [
            "collect", "build", "replay", "verify", "compare", "bundle", "audit", "stage",
        ][i / 24 % 8];
        let shard = (i * 37 + run * 13) % 997;
        nodes.push(json!({"id":format!("job{i}"),"kind":kind,"title":format!("{phase} artifact {shard:03} · batch {}",i/24)}));
    }
    for j in 0..(run % 4 + 1) {
        let end = 20 + j * 24;
        if end < steps {
            links.push(
                json!({"from":format!("job{end}"),"to":format!("job{}",end-8),"style":"supports"}),
            );
        }
    }
    for (name, anchor) in [
        ("signature A", "signer-a"),
        ("signature B", "signer-b"),
        ("reject build", ""),
        ("accept build", ""),
        ("freeze", "freeze-lease"),
        ("deploy", ""),
        ("fake override", "unsigned-report"),
    ] {
        let mut node = json!({"id":name,"kind":"Leap","title":name});
        if !anchor.is_empty() {
            node["tethers"] = json!([anchor]);
        }
        if name == "fake override" {
            node["meta"] = json!({"quarantined":true});
        }
        nodes.push(node);
    }
    for (a, b) in [
        ("signature A", "reject build"),
        ("signature B", "reject build"),
        ("reject build", "accept build"),
        ("freeze", "deploy"),
        ("fake override", "deploy"),
    ] {
        links.push(json!({"from":a,"to":b,"style":"opposes"}));
    }
    for i in 0..rings {
        for j in 0..3 {
            let id = format!("review-{i}-{j}");
            nodes.push(json!({"id":id,"kind":"Subgoal","title":format!("panel {} · {}",i+1,["ship","rebuild","defer"][j]),"side_of":"accept build"}));
            if fate == "held" || j != 2 {
                links.push(
                    json!({"from":id,"to":format!("review-{i}-{}",(j+1)%3),"style":"opposes"}),
                );
            }
            if fate == "held" {
                links.push(json!({"from":id,"to":"gate","style":"supports"}));
            }
        }
    }
    let kind = match fate {
        "held" => "Hole",
        "proved" => "Qed",
        _ => "Auto",
    };
    nodes.push(json!({"id":"gate","kind":kind,"title":format!("Release review · {fate}")}));
    for (i, node) in nodes.iter_mut().enumerate() {
        node["step_num"] = json!(i + 1);
    }
    json!({"format":"scry-trace/1","title":format!("Release review {run}"),"status":fate,"outposts":outposts,"nodes":nodes,"links":links})
}
