//! Top navigation bar with brand + wallet connection status.

use leptos::*;
use web_sys::MouseEvent;

use crate::state::{AppSignals, View};

/// The app header.
#[component]
pub fn Header(#[prop(into)] signals: AppSignals) -> impl IntoView {
    let wallet = signals.wallet;
    let is_admin = signals.is_admin;
    let view_signal = signals.view;

    // Which top-level section is current, for the nav underline. A poll's
    // detail page belongs to "Votes".
    let section = move || match view_signal.get() {
        View::List | View::Detail(_) => Section::Votes,
        View::Register => Section::Register,
        View::Admin => Section::Admin,
    };
    let nav_class = move |s: Section| {
        if section() == s {
            "py-2 text-ink border-b-2 border-brand-600"
        } else {
            "py-2 text-slate-600 border-b-2 border-transparent hover:text-ink"
        }
    };

    view! {
        <header class="bg-white border-b border-slate-200 sticky top-0 z-10">
            <div class="max-w-6xl mx-auto px-4 sm:px-8 py-3 flex flex-wrap items-center justify-between gap-x-8 gap-y-3">
                <div class="flex flex-wrap items-center gap-x-9 gap-y-2">
                    <button
                        class="flex items-center gap-2.5 min-h-[44px]"
                        on:click=move |_| view_signal.set(View::List)
                    >
                        <BallotMark />
                        <h1 class="text-xl font-extrabold tracking-tight text-ink">"Viche"</h1>
                    </button>

                    <nav class="flex items-center gap-7 text-[15px] font-medium" aria-label="Main">
                        <button
                            class=move || nav_class(Section::Votes)
                            on:click=move |_| view_signal.set(View::List)
                        >
                            "Votes"
                        </button>
                        <button
                            class=move || nav_class(Section::Register)
                            on:click=move |_| view_signal.set(View::Register)
                        >
                            "Register to Vote"
                        </button>
                        {move || is_admin.get().then(|| view! {
                            <button
                                class=move || nav_class(Section::Admin)
                                on:click=move |_| view_signal.set(View::Admin)
                            >
                                "Admin"
                            </button>
                        })}
                    </nav>
                </div>

                <div class="flex items-center gap-3">
                    {move || {
                        let w = wallet.get();
                        if w.connecting {
                            view! {
                                <span class="text-sm text-slate-600 animate-pulse">"Connecting..."</span>
                            }.into_view()
                        } else if let Some(addr) = &w.address {
                            view! {
                                <span
                                    class="flex items-center gap-2 text-sm font-mono px-3 py-2 rounded-lg bg-paper border border-slate-200"
                                    title=addr.clone()
                                >
                                    <span class="w-2 h-2 rounded-full bg-emerald-500" aria-hidden="true"></span>
                                    {shorten(addr)}
                                </span>
                                <span class="text-xs text-slate-600 hidden sm:inline">
                                    {w.chain_id.clone().unwrap_or_default()}
                                </span>
                            }.into_view()
                        } else {
                            view! {
                                <span class="text-sm text-slate-600 hidden sm:inline">"not connected"</span>
                            }.into_view()
                        }
                    }}

                    <ConnectButton signals=signals.clone() />
                </div>
            </div>

            {move || {
                let w = wallet.get();
                w.error.map(|e| view! {
                    <div class="bg-red-50 border-t border-red-200 text-red-800 text-sm px-4 py-2 text-center">
                        {e}
                    </div>
                })
            }}
        </header>

        <div class="bg-brand-100 text-brand-900 text-sm">
            <div class="max-w-6xl mx-auto px-4 sm:px-8 py-2.5 flex items-center gap-3">
                <ShieldIcon />
                <span>
                    "Your vote is anonymous: the proof is generated in this browser and your secret is never sent anywhere."
                </span>
            </div>
        </div>
    }
}

/// Top-level sections, for highlighting the current one in the nav.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Votes,
    Register,
    Admin,
}

/// The Viche mark: a ballot box with a tick.
#[component]
fn BallotMark() -> impl IntoView {
    view! {
        <svg class="text-brand-600" width="30" height="30" viewBox="0 0 32 32" fill="none" aria-hidden="true">
            <rect x="3" y="9" width="26" height="20" rx="3" stroke="currentColor" stroke-width="2.4"/>
            <path d="M11 9V4h10v5" stroke="currentColor" stroke-width="2.4" stroke-linejoin="round"/>
            <path d="M11 19l4 4 7-8" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
    }
}

/// Shield outline used by the privacy banner.
#[component]
fn ShieldIcon() -> impl IntoView {
    view! {
        <svg class="flex-none" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/>
        </svg>
    }
}

/// The connect / disconnect button.
#[component]
fn ConnectButton(#[prop(into)] signals: AppSignals) -> impl IntoView {
    let wallet = signals.wallet;
    let is_admin = signals.is_admin;

    view! {
        {move || {
            let w = wallet.get();
            if w.address.is_some() {
                let wallet_for_click = wallet;
                let signals_for_disconnect = signals.clone();
                view! {
                    <button
                        class="text-sm min-h-[44px] px-4 rounded-lg border border-slate-300 text-ink hover:bg-paper font-medium"
                        on:click=move |_: MouseEvent| {
                            wallet_for_click.update(|w| {
                                w.address = None;
                                w.error = None;
                            });
                            is_admin.set(false);
                            // Disconnecting must actually drop the
                            // credentials, not just hide the address: leaving
                            // the admin key or the plaintext secret in memory
                            // after an explicit disconnect is the shared-
                            // machine case this button exists for.
                            signals_for_disconnect.clear_admin_api_key();
                            signals_for_disconnect.secret_cleared();
                        }
                    >
                        "Disconnect"
                    </button>
                }.into_view()
            } else {
                let signals_for_click = signals.clone();
                view! {
                    <button
                        class="text-[15px] min-h-[44px] px-5 rounded-lg border-[1.5px] border-ink bg-white text-ink font-semibold hover:bg-ink hover:text-white disabled:opacity-50 transition"
                        on:click=move |_: MouseEvent| {
                            signals_for_click.wallet_connecting();
                            crate::actions::connect_wallet(signals_for_click.clone());
                        }
                        disabled=w.connecting
                    >
                        "Connect Wallet"
                    </button>
                }.into_view()
            }
        }}
    }
}

/// Truncate `0x1234...abcd` for display.
fn shorten(addr: &str) -> String {
    let len = addr.len();
    if len <= 10 {
        return addr.to_string();
    }
    format!("{}...{}", &addr[..6], &addr[len - 4..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorten_leaves_short_addresses_untouched() {
        assert_eq!(shorten("0x1234"), "0x1234");
        assert_eq!(shorten("0x12345678"), "0x12345678"); // exactly 10 chars
    }

    #[test]
    fn shorten_truncates_long_addresses() {
        let addr = "0x1234567890abcdef1234567890abcdef12345678";
        assert_eq!(shorten(addr), "0x1234...5678");
    }

    #[test]
    fn shorten_handles_the_boundary_at_eleven_chars() {
        // 11 chars is the first length that gets truncated.
        assert_eq!(shorten("0x123456789"), "0x1234...6789");
    }
}
