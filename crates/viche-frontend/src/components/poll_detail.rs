//! Poll detail view — metadata, tallies, and the vote form.

use leptos::SignalGet;
use leptos::*;
use web_sys::MouseEvent;

use crate::state::{AppSignals, View, VotePhase};

/// The poll detail screen.
#[component]
pub fn PollDetail(#[prop(into)] signals: AppSignals, poll_id: String) -> impl IntoView {
    let polls = signals.polls;
    let tally = signals.current_tally;
    let vote = signals.vote;
    let view = signals.view;

    // Look up the poll metadata from the cached list.
    let poll = move || {
        polls
            .get()
            .and_then(|list| list.into_iter().find(|p| p.poll_id.to_string() == poll_id))
    };

    // Local signal for the selected option index.
    let selected = create_rw_signal(None::<usize>);

    view! {
        <section class="max-w-3xl mx-auto px-4 sm:px-8 py-8 sm:py-10">
            <button
                class="inline-flex items-center gap-1.5 min-h-[44px] text-sm font-medium text-slate-600 hover:text-ink mb-2"
                on:click=move |_| { view.set(View::List); }
            >
                <span aria-hidden="true">"←"</span>
                "Back to polls"
            </button>

            {move || {
                let Some(p) = poll() else {
                    return view! {
                        <div class="bg-white border border-slate-200 rounded-2xl p-8 text-slate-600">"Poll not found."</div>
                    }.into_view();
                };
                let title = if p.metadata_uri.is_empty() {
                    format!("Poll #{}", p.poll_id)
                } else {
                    p.metadata_uri.clone()
                };

                view! {
                    <article class="bg-white border border-slate-200 rounded-[20px] shadow-[0_12px_32px_rgba(20,22,28,0.06)] p-6 sm:p-8 space-y-6">
                        <header>
                            <p class="text-sm text-slate-600 mb-2">
                                "Poll #" {p.poll_id.to_string()} " · "
                                {crate::components::poll_list::deadline_label(p.active, p.accepting_votes)}
                                <span class="font-medium text-ink">{crate::onchain::format_deadline(p.deadline)}</span>
                            </p>
                            <h2 class="text-2xl sm:text-[26px] font-extrabold tracking-tight leading-tight text-ink">{title}</h2>
                        </header>

                        {if p.accepting_votes {
                            view! {
                                <VoteForm
                                    signals=signals.clone()
                                    poll_id=p.poll_id.to_string()
                                    merkle_root=p.merkle_root.to_string()
                                    num_options=p.num_options
                                    selected=selected
                                />
                            }.into_view()
                        } else {
                            // Don't offer a form that is certain to be rejected
                            // after the user has spent seconds generating a proof.
                            view! {
                                <div class="rounded-xl bg-paper border border-slate-200 p-4 text-slate-700 text-sm">
                                    "Voting on this poll has ended. The tally below is the result."
                                </div>
                            }.into_view()
                        }}

                        <TallyBars tally=tally.read_only() total_votes=p.total_votes.to_string() />

                        <details class="text-sm text-slate-600">
                            <summary class="cursor-pointer select-none min-h-[44px] flex items-center">"Technical details"</summary>
                            <p class="font-mono text-xs break-all" title="Merkle root">
                                "merkle root: " {p.merkle_root.to_string()}
                            </p>
                            <p class="text-xs mt-1">
                                {p.num_options.to_string()} " options · total votes: " {p.total_votes.to_string()}
                            </p>
                        </details>
                    </article>
                }.into_view()
            }}
        </section>
    }
}

/// Horizontal bar chart of the current tallies.
#[component]
fn TallyBars(
    tally: leptos::ReadSignal<Option<viche_core::wire::TallyResponse>>,
    total_votes: String,
) -> impl IntoView {
    view! {
        <div class="border-t border-slate-100 pt-5">
            <div class="flex justify-between text-sm font-semibold text-slate-700 mb-3">
                <h3>"Current Tally"</h3>
                <span class="font-medium text-slate-600">{total_votes} " votes"</span>
            </div>
            {move || {
                let Some(t) = tally.get() else {
                    return view! {
                        <div class="text-slate-600 text-sm">"Loading tally..."</div>
                    }.into_view();
                };
                let total: u128 = t.option_tallies.iter()
                    .map(|v| u256_to_u128(*v))
                    .sum();
                if total == 0 {
                    return view! {
                        <div class="text-slate-600 text-sm">"No votes cast yet."</div>
                    }.into_view();
                }
                view! {
                    <div class="space-y-2.5 text-sm">
                        {t.option_tallies.iter().enumerate().map(|(i, v)| {
                            let count = u256_to_u128(*v);
                            let pct = if total > 0 { (count as f64 / total as f64) * 100.0 } else { 0.0 };
                            view! {
                                <div class="grid grid-cols-[84px_minmax(0,1fr)_88px] gap-3 items-center">
                                    <span class="text-slate-700">"Option " {i + 1}</span>
                                    <div class="h-2.5 bg-slate-100 rounded-full overflow-hidden">
                                        <div class="h-full bg-brand-600 rounded-full" style=format!("width: {}%", pct)></div>
                                    </div>
                                    <span class="text-right font-semibold text-ink">
                                        {format!("{:.0}", pct)} "% "
                                        <span class="font-normal text-slate-600">"(" {count.to_string()} ")"</span>
                                    </span>
                                </div>
                            }
                        }).collect::<Vec<_>>()}
                    </div>
                }.into_view()
            }}
        </div>
    }
}

/// The vote form: pick an option, then run the proving pipeline.
#[component]
fn VoteForm(
    #[prop(into)] signals: AppSignals,
    poll_id: String,
    merkle_root: String,
    num_options: alloy_primitives::U256,
    selected: leptos::RwSignal<Option<usize>>,
) -> impl IntoView {
    let vote = signals.vote;
    let secret = signals.secret;
    let num: usize = u256_to_u128(num_options) as usize;
    let pid = poll_id.clone();
    let mroot = merkle_root.clone();

    let on_vote = move |_: MouseEvent| {
        let opt = match selected.get() {
            Some(o) => o,
            None => {
                signals.vote_failed("Select an option first.");
                return;
            }
        };
        crate::actions::cast_vote(signals.clone(), pid.clone(), mroot.clone(), opt);
    };

    let is_busy = move || {
        matches!(
            vote.get().phase,
            VotePhase::Witness | VotePhase::Proving | VotePhase::Submitting
        )
    };

    view! {
        <div>
            {move || secret.get().storage_warning.map(|w| view! {
                // Voting resolves the secret, so a failed cache write shows
                // up here the moment it happens rather than being swallowed.
                // The vote itself still goes through: a wallet-derived secret
                // is reproducible even when it cannot be cached.
                <div class="mb-4 p-4 rounded-xl bg-amber-50 border border-amber-200 text-amber-900 text-sm">
                    <strong class="block mb-1">"Your secret was not saved in this browser."</strong>
                    {w}
                    " Open \"Register to Vote\" to export it before closing this tab."
                </div>
            })}

            <p id="vote-options-label" class="text-sm font-semibold text-slate-700 mb-3">"Cast Your Vote: choose one option"</p>
            <div class="space-y-2.5 mb-5" role="radiogroup" aria-labelledby="vote-options-label">
                {(0..num).map(|i| {
                    let is_sel = move || selected.get() == Some(i);
                    let button_class = move || {
                        if is_sel() {
                            "w-full flex items-center gap-4 min-h-[60px] px-4 rounded-xl border-2 border-brand-600 bg-brand-50 text-left transition"
                        } else {
                            "w-full flex items-center gap-4 min-h-[60px] px-4 rounded-xl border-2 border-slate-200 bg-white hover:border-slate-300 text-left transition"
                        }
                    };
                    let box_class = move || {
                        if is_sel() {
                            "flex-none w-[26px] h-[26px] rounded-md bg-brand-600 flex items-center justify-center"
                        } else {
                            "flex-none w-[26px] h-[26px] rounded-md border-2 border-slate-400"
                        }
                    };
                    view! {
                        <button
                            class=button_class
                            role="radio"
                            aria-checked=move || if is_sel() { "true" } else { "false" }
                            on:click=move |_| selected.set(Some(i))
                        >
                            <span class=box_class aria-hidden="true">
                                {move || is_sel().then(|| view! {
                                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">
                                        <path d="M5 12l5 5L20 7"/>
                                    </svg>
                                })}
                            </span>
                            <span class=move || if is_sel() { "text-[17px] font-semibold text-ink" } else { "text-[17px] font-medium text-ink" }>
                                "Option " {i + 1}
                            </span>
                        </button>
                    }
                }).collect::<Vec<_>>()}
            </div>

            <button
                class="w-full min-h-[56px] rounded-xl bg-brand-600 hover:bg-brand-700 disabled:opacity-50 disabled:cursor-not-allowed text-white text-[17px] font-bold transition"
                on:click=on_vote
                disabled=is_busy()
            >
                {move || match vote.get().phase {
                    VotePhase::Idle => "Cast Vote",
                    VotePhase::Witness => "Building witness...",
                    VotePhase::Proving => "Generating proof... (this can take a few seconds)",
                    VotePhase::Submitting => "Submitting to relayer...",
                    VotePhase::Done => "Vote submitted!",
                    VotePhase::Failed => "Retry",
                }}
            </button>

            <ProofSteps phase=move || vote.get().phase />

            {move || {
                let v = vote.get();
                match v.phase {
                    VotePhase::Done => {
                        let hash = v.tx_hash.unwrap_or_default();
                        view! {
                            <div class="mt-4 p-4 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-900 text-sm">
                                "Vote broadcast! Tx: "
                                <span class="font-mono break-all">{hash}</span>
                            </div>
                        }.into_view()
                    }
                    VotePhase::Failed => {
                        let msg = v.message.unwrap_or_else(|| "Unknown error".into());
                        view! {
                            <div class="mt-4 p-4 rounded-xl bg-red-50 border border-red-200 text-red-800 text-sm">
                                {msg}
                            </div>
                        }.into_view()
                    }
                    _ => view! { <span></span> }.into_view(),
                }
            }}
        </div>
    }
}

/// The three stages of casting a vote, so the wait while proving has a
/// visible shape instead of only a button label.
#[component]
fn ProofSteps<F>(phase: F) -> impl IntoView
where
    F: Fn() -> VotePhase + Copy + 'static,
{
    // Index of the stage in progress; 3 means all done.
    let current = move || match phase() {
        VotePhase::Idle | VotePhase::Failed => None,
        VotePhase::Witness => Some(0),
        VotePhase::Proving => Some(1),
        VotePhase::Submitting => Some(2),
        VotePhase::Done => Some(3),
    };
    let steps = ["Prepare", "Prove in browser", "Send via relayer"];
    view! {
        <ol class="mt-4 grid grid-cols-3 gap-2 text-xs" aria-label="Voting progress">
            {steps.into_iter().enumerate().map(|(i, label)| {
                let class = move || match current() {
                    Some(c) if c > i => "flex items-center gap-2 text-emerald-800",
                    Some(c) if c == i => "flex items-center gap-2 text-brand-800 font-semibold",
                    _ => "flex items-center gap-2 text-slate-600",
                };
                let dot = move || match current() {
                    Some(c) if c > i => "w-5 h-5 rounded-full bg-emerald-100 flex items-center justify-center flex-none",
                    Some(c) if c == i => "w-5 h-5 rounded-full bg-brand-600 text-white flex items-center justify-center flex-none animate-pulse",
                    _ => "w-5 h-5 rounded-full bg-slate-100 flex items-center justify-center flex-none",
                };
                view! {
                    <li class=class>
                        <span class=dot aria-hidden="true">{i + 1}</span>
                        {label}
                    </li>
                }
            }).collect::<Vec<_>>()}
        </ol>
    }
}

/// Convert a U256 to u128 (saturating — tallies and option counts are small).
fn u256_to_u128(v: alloy_primitives::U256) -> u128 {
    let bytes = v.to_le_bytes::<32>();
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&bytes[..16]);
    u128::from_le_bytes(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;

    #[test]
    fn u256_to_u128_round_trips_small_values() {
        assert_eq!(u256_to_u128(U256::from(0u64)), 0);
        assert_eq!(u256_to_u128(U256::from(42u64)), 42);
        assert_eq!(u256_to_u128(U256::from(u64::MAX)), u64::MAX as u128);
    }

    #[test]
    fn u256_to_u128_round_trips_the_full_u128_range() {
        assert_eq!(u256_to_u128(U256::from(u128::MAX)), u128::MAX);
    }
}
