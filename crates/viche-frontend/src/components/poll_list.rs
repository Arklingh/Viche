//! Poll list view — the landing screen.

use leptos::*;
use viche_core::wire::PollData;

use crate::state::{AppSignals, View};

/// The poll list screen.
#[component]
pub fn PollList(#[prop(into)] signals: AppSignals) -> impl IntoView {
    let polls = signals.polls;
    let polls_error = signals.polls_error;

    // Clone for the refresh button closure.
    let refresh_signals = signals.clone();

    // Trigger a fetch on mount if we don't have data yet.
    crate::actions::fetch_polls_on_mount(signals.clone());

    view! {
        <section class="max-w-6xl mx-auto px-4 sm:px-8 py-8 sm:py-10">
            <div class="flex flex-wrap items-end justify-between gap-4 mb-6">
                <div>
                    <h2 class="text-3xl sm:text-[34px] font-extrabold tracking-tight text-ink">"Active Votes"</h2>
                    <p class="mt-1.5 text-[15px] text-slate-600">
                        "Pick a poll to see its options and cast your vote."
                    </p>
                </div>
                <button
                    class="min-h-[44px] px-4 rounded-lg border border-slate-300 bg-white text-sm font-medium text-ink hover:bg-paper"
                    on:click=move |_| { crate::actions::refresh_polls(refresh_signals.clone()); }
                >
                    "Refresh"
                </button>
            </div>

            {move || {
                if let Some(e) = polls_error.get() {
                    view! {
                        <div class="bg-red-50 border border-red-200 text-red-800 rounded-2xl p-5">
                            <p class="font-semibold">"Failed to load polls"</p>
                            <p class="text-sm mt-1">{e}</p>
                        </div>
                    }.into_view()
                } else if let Some(list) = polls.get() {
                    if list.is_empty() {
                        view! {
                            <div class="bg-white border border-slate-200 rounded-2xl text-slate-600 text-center py-16">
                                "No polls have been created yet."
                            </div>
                        }.into_view()
                    } else {
                        view! {
                            <div class="bg-white border border-slate-200 rounded-2xl overflow-hidden divide-y divide-slate-100">
                                {list.iter()
                                    .map(|p| {
                                        let card_signals = signals.clone();
                                        view! { <PollCard signals=card_signals poll=p.clone() /> }
                                    })
                                    .collect::<Vec<_>>()}
                            </div>
                        }.into_view()
                    }
                } else {
                    view! {
                        <div class="bg-white border border-slate-200 rounded-2xl p-4 space-y-3">
                            <div class="viche-shimmer h-16 rounded-lg"></div>
                            <div class="viche-shimmer h-16 rounded-lg"></div>
                        </div>
                    }.into_view()
                }
            }}
        </section>
    }
}

#[component]
fn PollCard(#[prop(into)] signals: AppSignals, poll: PollData) -> impl IntoView {
    let view_signal = signals.view;
    let poll_id = poll.poll_id.to_string();
    let poll_id_for_click = poll_id.clone();
    let poll_id_for_tally = poll_id.clone();
    let open = poll.active && poll.accepting_votes;
    // Open polls get the accent edge; finished ones recede. `!` because the
    // list's `divide-y` sets every side's border colour with a more specific
    // selector.
    let row_class = if open {
        "w-full text-left grid grid-cols-[minmax(0,1fr)_auto] sm:grid-cols-[minmax(0,1fr)_96px_128px] gap-x-6 gap-y-3 items-center px-6 py-5 border-l-4 !border-l-brand-600 hover:bg-brand-50 transition"
    } else {
        "w-full text-left grid grid-cols-[minmax(0,1fr)_auto] sm:grid-cols-[minmax(0,1fr)_96px_128px] gap-x-6 gap-y-3 items-center px-6 py-5 border-l-4 !border-l-transparent hover:bg-paper transition"
    };
    let title = if poll.metadata_uri.is_empty() {
        format!("Poll #{poll_id}")
    } else {
        poll.metadata_uri.clone()
    };

    view! {
        <button
            class=row_class
            on:click=move |_| {
                view_signal.set(View::Detail(poll_id_for_click.clone()));
                crate::actions::fetch_tally(signals.clone(), poll_id_for_tally.clone());
            }
        >
            <div class="min-w-0">
                <div class="text-xs font-semibold tracking-wider uppercase text-slate-600 mb-1.5">
                    "Poll #"{poll_id.clone()}" · "{poll.num_options.to_string()}" options"
                </div>
                <p class=if open { "text-lg font-bold leading-snug text-ink" } else { "text-lg font-semibold leading-snug text-slate-600" }>
                    {title}
                </p>
                <p class="text-sm text-slate-600 mt-1" title="Voting deadline">
                    {deadline_label(poll.active, poll.accepting_votes)}
                    {crate::onchain::format_deadline(poll.deadline)}
                </p>
                <p class="text-xs text-slate-600 mt-1 font-mono truncate" title=poll.merkle_root.to_string()>
                    "root " {shorten_hex(&poll.merkle_root.to_string())}
                </p>
            </div>
            <div class="hidden sm:block text-sm text-slate-600">
                <div class="text-xl font-bold text-ink">{poll.total_votes.to_string()}</div>
                "votes"
            </div>
            <div class="justify-self-end">
                <PollStatusBadge active=poll.active accepting=poll.accepting_votes deadline=poll.deadline />
            </div>
        </button>
    }
}

pub fn deadline_label(active: bool, accepting: bool) -> &'static str {
    if active && accepting {
        "Voting closes "
    } else {
        "Voting closed "
    }
}

/// Coloured status pill.
#[component]
fn PollStatusBadge(
    active: bool,
    accepting: bool,
    deadline: alloy_primitives::U256,
) -> impl IntoView {
    let (label, classes) = if !active {
        ("Closed".to_string(), "bg-slate-100 text-slate-700")
    } else if !accepting {
        ("Voting ended".to_string(), "bg-slate-100 text-slate-700")
    } else {
        let now = (js_sys::Date::now() / 1000.0) as u64;
        let label = u64::try_from(deadline)
            .ok()
            .and_then(|d| time_left_label(d, now))
            .unwrap_or_else(|| "Active".to_string());
        // Amber once a day or less is left, so a closing poll stands out.
        let urgent = u64::try_from(deadline).is_ok_and(|d| d.saturating_sub(now) <= 86_400);
        (
            label,
            if urgent {
                "bg-amber-100 text-amber-900"
            } else {
                "bg-emerald-100 text-emerald-900"
            },
        )
    };
    view! {
        <span class=format!("inline-block whitespace-nowrap text-[13px] font-semibold px-3 py-1.5 rounded-full {}", classes)>
            {label}
        </span>
    }
}

/// "6 days left", "1 day left", "5 h left", "< 1 h left"; `None` once the
/// deadline has passed (the caller then shows the poll's own status).
pub fn time_left_label(deadline_secs: u64, now_secs: u64) -> Option<String> {
    let left = deadline_secs.checked_sub(now_secs).filter(|&s| s > 0)?;
    let days = left / 86_400;
    let hours = left / 3_600;
    Some(match (days, hours) {
        (0, 0) => "< 1 h left".to_string(),
        (0, h) => format!("{h} h left"),
        (1, _) => "1 day left".to_string(),
        (d, _) => format!("{d} days left"),
    })
}

fn shorten_hex(s: &str) -> String {
    let len = s.len();
    if len <= 12 {
        return s.to_string();
    }
    format!("{}...{}", &s[..8], &s[len - 4..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorten_hex_leaves_short_strings_untouched() {
        assert_eq!(shorten_hex("0xabcd"), "0xabcd");
        assert_eq!(shorten_hex("0x1234abcd"), "0x1234abcd"); // exactly 12 chars
    }

    #[test]
    fn time_left_counts_whole_days_then_hours() {
        let now = 1_000_000;
        assert_eq!(
            time_left_label(now + 6 * 86_400 + 7_200, now).as_deref(),
            Some("6 days left")
        );
        assert_eq!(
            time_left_label(now + 86_400 + 5, now).as_deref(),
            Some("1 day left")
        );
        assert_eq!(
            time_left_label(now + 5 * 3_600 + 59, now).as_deref(),
            Some("5 h left")
        );
        assert_eq!(
            time_left_label(now + 59, now).as_deref(),
            Some("< 1 h left")
        );
    }

    #[test]
    fn time_left_is_none_once_the_deadline_has_passed() {
        assert_eq!(time_left_label(100, 100), None);
        assert_eq!(time_left_label(100, 200), None);
    }

    #[test]
    fn shorten_hex_truncates_long_roots() {
        let root = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab";
        assert_eq!(shorten_hex(root), "0x123456...90ab");
    }
}
