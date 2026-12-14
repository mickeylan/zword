// theme-lint: 0
//! Resolve and rank local matches, then merge remote search results.

use super::*;

/// The rows made without the engine: for a name, matching functions, tabs,
/// imports, exports and bookmarks; for `>`, the commands; with nothing
/// typed, the recent places and bookmarks; for Go to, its target and names
/// that start like it.
pub(super) fn local_hits(
    functions: &[FunctionRow],
    query: &Query,
    sources: &Sources,
    resolution: Option<&Resolution>,
) -> Vec<Hit> {
    let macho = is_macho(functions);
    let hit = |row: &FunctionRow, address| Hit::function(row, address, HitKind::Function, macho);
    match query {
        Query::Empty => {
            let mut rows: Vec<Hit> = sources.recent.iter().map(Hit::recent).collect();
            rows.extend(
                sources
                    .bookmarks
                    .iter()
                    .map(|bookmark| Hit::bookmark(bookmark, functions)),
            );
            if rows.is_empty() {
                rows.extend(
                    functions
                        .iter()
                        .take(RESULT_LIMIT)
                        .map(|row| hit(row, row.address)),
                );
            }
            rows
        }
        Query::Address(address) => functions
            .binary_search_by_key(address, |row| row.address)
            .ok()
            .map(|index| hit(&functions[index], *address))
            .into_iter()
            .collect(),
        Query::Name(term) => name_hits(functions, term, sources, RESULT_LIMIT),
        Query::Commands(filter) => command_hits(&sources.commands, filter),
        Query::GoTo(input) => {
            let mut rows = Vec::new();
            if let Some(Resolution::Ok(goal)) = resolution {
                rows.push(goal_hit(goal, functions, macho));
            }
            if let Ok(Expr::Name { name, delta: 0, .. }) = target::parse(input) {
                for suggestion in name_hits(functions, &name, sources, SUGGESTIONS) {
                    if suggestion.kind != HitKind::Tab
                        && !rows.iter().any(|row| row.target == suggestion.target)
                    {
                        rows.push(suggestion);
                    }
                }
            }
            rows
        }
        _ => Vec::new(),
    }
}

/// Go to's target as a row: the function holding it (named as the list
/// names it, with the offset), else data, named by what was typed or by
/// its section.
fn goal_hit(goal: &Goal, functions: &[FunctionRow], macho: bool) -> Hit {
    let place = goal.place.as_ref().map(Place::name);
    if let Some(entry) = containing(functions, goal.address)
        && let Ok(index) = functions.binary_search_by_key(&entry, |row| row.address)
    {
        let kind = if entry == goal.address {
            HitKind::Function
        } else {
            HitKind::Inside
        };
        let mut hit = Hit::function(&functions[index], goal.address, kind, macho);
        if let Some((named, _)) = &goal.named
            && *named != hit.title
        {
            hit.tip = text::display_text(
                &format!(
                    "{} = {}\n{}",
                    text::display_label(named),
                    text::addr(goal.address),
                    hit.tip
                ),
                1024,
                true,
            );
        }
        return hit;
    }
    let (title, kind) = match &goal.named {
        Some((named, kind)) if *kind != HitKind::Function => (named.clone(), *kind),
        Some((named, _)) => (named.clone(), HitKind::Data),
        None => (
            place.map_or_else(|| "Data".to_owned(), |place| format!("Data in {place}")),
            HitKind::Data,
        ),
    };
    let mut tip = format!(
        "{}: data no loaded function holds",
        text::addr(goal.address)
    );
    if let Some(place) = place {
        tip.push_str(&format!("\nIn {}", text::display_label(place)));
    }
    let mut hit = Hit::place(kind, title, goal.address, functions, tip);
    hit.target = Some(QuickOpenAction::Data {
        address: goal.address,
    });
    hit
}

/// Loaded functions, open tabs, imports, exports and bookmarks whose name
/// matches `term`: exact, then prefix, then substring, each rank in that
/// order of kinds; one row per place.
fn name_hits(functions: &[FunctionRow], term: &str, sources: &Sources, limit: usize) -> Vec<Hit> {
    let term = term.to_lowercase();
    let macho = is_macho(functions);
    let mut ranked: Vec<(usize, Hit)> = Vec::new();
    let mut counts = [0usize; 3];
    let mut push = |rank: usize, hit: Hit, ranked: &mut Vec<(usize, Hit)>| {
        if counts[rank] < limit {
            counts[rank] += 1;
            ranked.push((rank, hit));
        }
    };
    for tab in &sources.tabs {
        if let Some(rank) = name_rank(&tab.label, &term) {
            push(rank, Hit::tab(tab), &mut ranked);
        }
    }
    for row in functions {
        // The Mach-O C symbol without its linkage underscore ranks as the
        // shown name does: "strcoll" is exact for _strcoll.
        let bare = row
            .name
            .as_deref()
            .filter(|_| macho)
            .and_then(|name| name.strip_prefix('_'));
        let names = [row.annotated_name.as_deref(), row.name.as_deref(), bare];
        let rank = if names.iter().all(Option::is_none) {
            name_rank(&row.display_name(), &term)
        } else {
            names
                .into_iter()
                .flatten()
                .filter_map(|name| name_rank(name, &term))
                .min()
        };
        if let Some(rank) = rank {
            push(
                rank,
                Hit::function(row, row.address, HitKind::Function, macho),
                &mut ranked,
            );
        }
    }
    for symbol in sources.symbols() {
        let rank = [symbol.name.as_str(), symbol.raw.as_str()]
            .into_iter()
            .filter_map(|name| name_rank(name, &term))
            .min();
        if let Some(rank) = rank {
            push(rank, Hit::symbol(symbol, functions), &mut ranked);
        }
    }
    for bookmark in &sources.bookmarks {
        if let Some(rank) = bookmark
            .label
            .as_deref()
            .and_then(|label| name_rank(label, &term))
        {
            push(rank, Hit::bookmark(bookmark, functions), &mut ranked);
        }
    }
    ranked.sort_by_key(|(rank, hit)| (*rank, hit.kind.group()));
    let mut rows: Vec<Hit> = Vec::new();
    for (_, hit) in ranked {
        // An import's stub is often the loaded function itself.
        if !rows.iter().any(|row| row.target == hit.target) {
            rows.push(hit);
        }
        if rows.len() == limit {
            break;
        }
    }
    rows
}

fn name_rank(name: &str, term: &str) -> Option<usize> {
    let name = name.to_lowercase();
    if name == term {
        Some(0)
    } else if name.starts_with(term) {
        Some(1)
    } else if name.contains(term) {
        Some(2)
    } else {
        None
    }
}

/// How well `text` matches a command filter: at the start, at a word's
/// start, anywhere, or as a subsequence of letters ("tgi" for Toggle
/// Inspector); None for no match.
pub(super) fn command_rank(text: &str, filter: &str) -> Option<usize> {
    let text = text.to_lowercase();
    if text.starts_with(filter) {
        return Some(0);
    }
    if text.match_indices(filter).any(|(at, _)| {
        text[..at]
            .chars()
            .next_back()
            .is_some_and(|before| !before.is_alphanumeric())
    }) {
        return Some(1);
    }
    if text.contains(filter) {
        return Some(2);
    }
    let mut letters = text.chars();
    filter
        .chars()
        .filter(|c| !c.is_whitespace())
        .all(|wanted| letters.any(|c| c == wanted))
        .then_some(3)
}

/// The palette's commands matching `filter`, best first, in menu order;
/// all of them for an empty filter.
fn command_hits(commands: &[PaletteCommand], filter: &str) -> Vec<Hit> {
    let filter = filter.to_lowercase();
    let mut ranked: Vec<(usize, Hit)> = commands
        .iter()
        .filter_map(|command| {
            let rank = command
                .search_texts()
                .into_iter()
                .flatten()
                .chain([format!("{} {}", command.menu, command.label)])
                .filter_map(|text| command_rank(&text, &filter))
                .min()?;
            Some((rank, Hit::command(command)))
        })
        .collect();
    ranked.sort_by_key(|(rank, hit)| (*rank, hit.target.is_none()));
    ranked.into_iter().map(|(_, hit)| hit).collect()
}

pub(super) fn combined_hits(
    local: &[Hit],
    remote: Option<&Result<SearchResult, String>>,
) -> Vec<Hit> {
    let mut extra = Vec::<Hit>::new();
    if let Some(Ok(remote)) = remote {
        // Keep wider-index matches discoverable even if the loaded list fills.
        let remote_limit = RESULT_LIMIT - local.len().min(RESULT_LIMIT * 2 / 3);
        for hit in &remote.rows {
            if extra.len() == remote_limit {
                break;
            }
            if hit.target.is_none()
                || !local
                    .iter()
                    .chain(&extra)
                    .any(|row| row.target == hit.target)
            {
                extra.push(hit.clone());
            }
        }
    }
    if extra.is_empty() {
        // Nothing from the engine: every local row (all the commands).
        return local.to_vec();
    }
    let remaining = RESULT_LIMIT.saturating_sub(extra.len());
    local.iter().take(remaining).cloned().chain(extra).collect()
}

pub(super) fn search_remote(
    client: &McpClient,
    binary_id: &str,
    query: &Query,
    current: impl Fn() -> bool,
) -> Result<SearchResult, String> {
    let call = |tool, arguments| search_call(client, tool, arguments, &current);
    match query {
        Query::Name(name) => {
            let value = call(
                "find_functions",
                json!({
                    "binary_id": binary_id, "name_contains": name, "ignore_case": true, "limit": RESULT_LIMIT,
                }),
            )?;
            parse_sweep_names(&value)
        }
        Query::Address(address) => {
            let address = *address;
            let saved = call(
                "find_functions",
                json!({
                    "binary_id": binary_id, "containing": hex(address), "limit": RESULT_LIMIT, "probe_limit": 8,
                }),
            );
            if let Ok(value) = saved {
                let rows = confirmed_sweep_hits(&value, address);
                if !rows.is_empty() {
                    return Ok(SearchResult { rows, notice: None });
                }
            }
            let resolved = call(
                "function_at",
                json!({
                    "binary_id": binary_id, "address": hex(address), "detail": "full", "budget_ms": 450,
                }),
            );
            let mut result = SearchResult::default();
            match resolved {
                Ok(value) => {
                    if let Some(hit) = confirmed_address_hit(&value, address) {
                        result.rows.push(hit);
                    } else {
                        result.notice = Some("No containing function confirmed.".into());
                    }
                }
                Err(message) => result.notice = Some(message),
            }
            result.rows.push(Hit::unmapped_address(address));
            Ok(result)
        }
        Query::Strings(query) => {
            let mut arguments = string_arguments(binary_id, query, 0);
            arguments["limit"] = json!(RESULT_LIMIT);
            let value = call("search_strings", arguments)?;
            let page = StringPage::parse(&value)?;
            if !page.status.has_answer() {
                return Err(reply_message(&value, page.status.label()));
            }
            let rows = page
                .rows
                .into_iter()
                .take(RESULT_LIMIT)
                .map(Hit::string)
                .collect();
            Ok(SearchResult {
                rows,
                notice: results_notice(page.status, page.next_offset),
            })
        }
        _ => Ok(SearchResult::default()),
    }
}

pub(super) fn parse_sweep_names(value: &Value) -> Result<SearchResult, String> {
    if value["status"] == "sweep_not_prepared" {
        return Ok(SearchResult {
            rows: Vec::new(),
            notice: Some("Showing loaded functions. Analyze to search the wider index.".into()),
        });
    }
    let status = Status::parse(&value["status"]);
    if !status.has_answer() {
        return Err(reply_message(value, status.label()));
    }
    let functions = value["functions"]
        .as_array()
        .ok_or("The search reply has no function list.")?;
    let rows = functions
        .iter()
        .take(RESULT_LIMIT)
        .filter_map(FunctionRow::parse)
        .map(|row| Hit::function(&row, row.address, HitKind::Index, false))
        .collect();
    Ok(SearchResult {
        rows,
        notice: results_notice(status, value["next_offset"].as_u64()),
    })
}

fn results_notice(status: Status, continuation: Option<impl Copy>) -> Option<String> {
    let message = match (status, continuation.is_some()) {
        (Status::Partial, true) => "Partial index · more matches available.",
        (Status::Partial, false) => "Partial index.",
        (_, true) => "More matches available. Narrow the query.",
        _ => return None,
    };
    Some(message.into())
}

pub(super) fn confirmed_sweep_hits(value: &Value, queried: u64) -> Vec<Hit> {
    if !Status::parse(&value["status"]).has_answer() {
        return Vec::new();
    }
    value["functions"]
        .as_array()
        .into_iter()
        .flatten()
        .take(RESULT_LIMIT)
        .filter_map(|hit| {
            let row = FunctionRow::parse(hit)?;
            match hit["address_match"].as_str()? {
                "entry" if row.address == queried => {
                    Some(Hit::function(&row, queried, HitKind::Function, false))
                }
                "body" if row.address <= queried => {
                    let instruction = parse_address(&hit["instruction_address"])?;
                    let kind = if instruction == row.address {
                        HitKind::Function
                    } else {
                        HitKind::Inside
                    };
                    (instruction <= queried).then(|| Hit::function(&row, instruction, kind, false))
                }
                _ => None,
            }
        })
        .collect()
}

pub(super) fn confirmed_address_hit(value: &Value, queried: u64) -> Option<Hit> {
    if !Status::parse(&value["status"]).has_answer()
        || parse_address(&value["address"]) != Some(queried)
    {
        return None;
    }
    let row = FunctionRow::parse(&value["function"])?;
    match value["match"].as_str()? {
        "entry" if row.address == queried => {
            Some(Hit::function(&row, queried, HitKind::Function, false))
        }
        // function_at reports body only after checking recovered instructions.
        "body" if row.address < queried => {
            Some(Hit::function(&row, queried, HitKind::Inside, false))
        }
        _ => None,
    }
}

fn search_call(
    client: &McpClient,
    tool: &str,
    arguments: Value,
    current: &impl Fn() -> bool,
) -> Result<Value, String> {
    // Keep Quick Open's single request slot usable even behind a long sweep.
    if !current() {
        return Err("Search superseded.".into());
    }
    let result = client
        .call_tool(tool, arguments, SEARCH_TIMEOUT)
        .map_err(|error| format!("{tool}: {error}"))?;
    if !current() {
        return Err("Search superseded.".into());
    }
    match reply_error(&result) {
        Some(ReplyError::Other(message)) => Err(format!("{tool}: {message}")),
        Some(ReplyError::BudgetTooSmall { .. }) => {
            Err(format!("{tool}: the reply exceeded the search budget."))
        }
        None => Ok(result),
    }
}
