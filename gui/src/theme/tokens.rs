//! Sizes of the classic look: the type scale, spacing and metrics.
//!
//! These are the only sizes the GUI uses. Text sizes are set together with
//! their family through the helpers in [`super::text`] and
//! [`super::fonts`], never as a bare number at a call site.

// ---- Type scale (points) ---------------------------------------------------

/// Meta text: counts, status words, badges, provenance labels, column
/// headers, the status bar, hints, empty states, warnings and errors under
/// panes, small actions, key hints. Sans.
pub const CAPTION: f32 = 11.0;
/// Groups inside a pane ("Segments", "Sources", "Clients"). Sans semibold,
/// text_muted.
pub const SUBHEADER: f32 = 11.0;
/// File, view and sub tabs; toolbar and dialog buttons; menus; sidebar
/// rows; form labels; dialog prose; tooltips. Sans.
pub const UI: f32 = 12.0;
/// Every pane, section and dialog header, and tab-group headers. Sans
/// semibold, text_strong.
pub const HEADER: f32 = 12.0;
/// Code: disassembly, pseudocode, IR, hex, log; every address, byte,
/// function or symbol name in lists, tables and pickers. Mono. This is the
/// default; the user setting moves it within [`CODE_MIN`]..=[`CODE_MAX`].
pub const CODE: f32 = 13.0;
pub const CODE_MIN: f32 = 11.0;
pub const CODE_MAX: f32 = 18.0;
/// Secondary addresses in meta rows ("in 0x…", selection summary). Mono.
pub const CODE_META: f32 = 11.0;
/// The pane's subject: the function heading and the file summary title.
/// Mono, the heaviest bundled weight.
pub const TITLE: f32 = 15.0;
/// Nothing visible is smaller than this.
pub const MIN_TEXT: f32 = 11.0;

// ---- Spacing scale ---------------------------------------------------------

pub const S0: f32 = 0.0;
pub const S1: f32 = 2.0;
pub const S2: f32 = 4.0;
pub const S3: f32 = 6.0;
pub const S4: f32 = 8.0;
pub const S5: f32 = 12.0;
pub const S6: f32 = 16.0;

/// Space between widgets (x, y).
pub const ITEM_SPACING: [f32; 2] = [S3, S1];
/// Padding inside buttons (x, y).
pub const BUTTON_PADDING: [f32; 2] = [S3, S1];
/// Height of a clickable widget.
pub const INTERACT_H: f32 = 18.0;
/// Horizontal padding inside a table cell.
pub const CELL_PAD_X: f32 = S3;

// ---- Rows, bars and tabs ---------------------------------------------------

/// Every list and table row.
pub const ROW: f32 = 18.0;
/// Extra height over the code font's line height for code rows.
pub const CODE_ROW_EXTRA: f32 = 2.0;
/// File tabs (the strip under the toolbar).
pub const TAB_H: f32 = 26.0;
/// View tabs (the inspector's views).
pub const VIEW_TAB_H: f32 = 22.0;
/// Sub tabs (Overview, Search and References sections).
pub const SUB_TAB_H: f32 = 20.0;
/// Horizontal padding inside a tab, each side.
pub const TAB_PAD_X: f32 = 7.0;
/// The "»" cell that lists overflowed tabs.
pub const OVERFLOW_W: f32 = 22.0;
/// A pane header row, with a 1px rule below.
pub const HEADER_H: f32 = 22.0;
/// The status bar.
pub const STATUS_H: f32 = 22.0;

// ---- Lines -----------------------------------------------------------------

/// Rules and dividers.
pub const HAIRLINE: f32 = 1.0;
/// The active tab's top line.
pub const ACTIVE_LINE: f32 = 2.0;
/// A tag or group colour stripe.
pub const STRIPE: f32 = 3.0;
/// Corner radius of everything, graph cards included.
pub const RADIUS: u8 = 0;

// ---- Layout ----------------------------------------------------------------

/// The narrowest the code pane gets before the rails fold.
pub const MIN_CENTER: f32 = 480.0;
/// Dialogs open this far below the bottom of the toolbar and tab strip.
pub const DIALOG_TOP_GAP: f32 = 40.0;
/// Paged tables fetch more when the view is this many rows from the end.
pub const PREFETCH_ROWS: usize = 64;
/// How long a [`super::widgets::flash`] notice stays, in seconds.
pub const FLASH_SECS: f64 = 1.6;
