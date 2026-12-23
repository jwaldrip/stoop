{
    write_jobs(legs.len());
    // Even a full older matrix must not join or delay the newest batch.
    // A bad newest receipt must not be replaced by the older one either.
    let mut older = run.clone();
    older["id"] = json!(9);
    fs::write(dir.0.join("run9"), older.to_string()).unwrap();
    write_history("jobs9", 9, 100, legs.len());
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[run,older]}).to_string(),
    )
    .unwrap();
    let mut reference = None;
    // A failed lookup must never turn into a lookup of the corresponding GitHub logs.
    // Finish with the original response so a leaked refusal cannot hide behind a miss.
    for scenario in [
        "batch",
        "receipts-unsupported",
        "receipts-partial",
        "receipts-bad-echo",
        "receipts-unreadable",
        "receipts-rate-limited",
        "receipts-slow",
        "batch",
    ] {
        managed_state.lock().unwrap().begin_plan(scenario);
        let started = std::time::Instant::now();
        let (report, remaining) = plan(&legs, false, Some(&managed_socket));
        let rows = &report["jobs"][0]["legs"];
        let reach = last_reach.borrow();
        let reach = reach.as_ref().unwrap();
        let state = managed_state.lock().unwrap();
        assert_eq!(state.receipt_reads.len(), 1, "{scenario}");
        let requests = &state.receipt_reads[0];
        assert_eq!(requests.len(), legs.len(), "{scenario}");
        for i in 0..legs.len() {
            let job = json!({"run_id":"10", "run_attempt":1, "job_id":(20 + i).to_string()});
            assert!(requests.contains(&job), "{scenario}: missing {job}");
        }
        assert_eq!(reach["receipts"]["requests"], 1, "{scenario}");
        assert_eq!(reach["receipts"]["jobs"], legs.len(), "{scenario}");
        assert_eq!(reach["github"]["logs"], 0);
        assert_eq!(reach["github"]["log_retries"], 0);
        if scenario == "batch" {
            assert!(remaining.is_none(), "{report}");
            assert_eq!(report["skip"], ",test,");
            assert_eq!(reach["receipts"]["found"], legs.len());
            assert_eq!(reach["revalidation"]["omitted_commands"], legs.len());
            assert_eq!(state.uses.len(), legs.len());
            for (i, notice) in expected_uses.iter().enumerate() {
                assert_eq!(rows[i]["decision"], "skip");
                assert_eq!(
                    rows[i]["log"],
                    format!("https://github.com/example/project/actions/runs/10/job/{}", 20 + i)
                );
                assert_eq!(state.uses.iter().filter(|item| *item == notice).count(), 1);
            }
            if let Some(original) = &reference {
                assert_eq!(rows, original);
            } else {
                reference = Some(rows.clone());
            }
        } else {
            assert_eq!(remaining.unwrap()["include"], json!(legs), "{scenario}");
            assert_eq!(report["skip"], ",", "{scenario}");
            assert!(rows.as_array().unwrap().iter().all(|r| r["decision"] == "run"));
            assert_eq!(reach["receipts"]["unreadable"], legs.len(), "{scenario}");
            assert_eq!(reach["revalidation"]["omitted_commands"], 0);
            assert!(state.uses.is_empty(), "{scenario}");
            if scenario == "receipts-slow" {
                // The responder waits out the requested deadline, not a per-job timer.
                let waiting = reach["ms"]["receipts"].as_u64().unwrap();
                assert!(waiting > 0 && waiting < budget.parse::<u64>().unwrap() * 1000, "{reach}");
                assert!(started.elapsed() < std::time::Duration::from_secs(budget.parse().unwrap()));
            }
        }
    }
}
