# Opt-in desk entry rules

Rules a multi-agent paper desk typically enforces on top of the core caps. Every rule is **off by default**
(`None` / `false`), so existing policies behave exactly as before. They only look at **new exposure**: a SELL that
reduces an existing long, or a BUY that only covers an existing short, is never blocked by them. When a rule is on
and its input is missing, it **fails closed** for new entries. Non-finite inputs (NaN, infinity) are rejected when
the proposal or snapshot is parsed.

| `RiskPolicy` field | Input | Veto codes |
| :--- | :--- | :--- |
| `min_signal_score` | `TradeProposal.signal_score` | `SIGNAL_SCORE_MISSING`, `SIGNAL_SCORE_BELOW_MIN` |
| `max_sector_positions` | `TradeProposal.sector`, `Position.sector` (case-insensitive; an open position with no sector counts toward every sector) | `SECTOR_MISSING`, `SECTOR_CAP_EXCEEDED` |
| `correlation_merge_threshold` | `PortfolioSnapshot.pair_correlations` (`"AAA\|BBB"`, either order) | `CORRELATED_RISK_EXCEEDED`, `CORRELATED_RISK_UNKNOWN` |
| `max_drawdown_from_peak_pct` | `PortfolioSnapshot.equity_peak_usd` | `DRAWDOWN_PEAK_UNKNOWN`, `MAX_DRAWDOWN_FROM_PEAK_BREACHED` |
| `max_consecutive_losses` | `PortfolioSnapshot.recent_trade_wins` (oldest first) | `LOSING_STREAK_UNKNOWN`, `LOSING_STREAK_LIMIT_REACHED` |
| `max_stale_bars` | `TradeProposal.data_as_of`, `data_interval` (`1d` default; `1m 5m 15m 30m 1h 60m`) | `MARKET_DATA_STALE` |
| `require_day_time_in_force` | `TradeProposal.time_in_force` | `TIME_IN_FORCE_NOT_DAY` |
| `require_regular_hours_entries` | `TradeProposal.outside_rth` (must be `false`) | `OUTSIDE_RTH_ENTRY_BLOCKED` |
| `allowed_asset_classes` | `TradeProposal.asset_class` | `ASSET_CLASS_MISSING`, `ASSET_CLASS_NOT_ALLOWED` |
| `allowed_listing_countries` | `TradeProposal.listing_country` | `LISTING_COUNTRY_MISSING`, `LISTING_COUNTRY_NOT_ALLOWED` |
| `max_net_exposure_pct` | positions + order | `MAX_NET_EXPOSURE_EXCEEDED` |
| `unstopped_position_heat_pct` (default `10.0`) | positions without a stop | (feeds `MAX_TOTAL_HEAT_EXCEEDED`) |
| `kelly_win_rate_source` (default `proposal_confidence`) | `measured`: `PortfolioSnapshot.measured_win_rate`, `measured_payoff_ratio` | `NEGATIVE_KELLY_EDGE`, `KELLY_POSITION_SIZE_EXCEEDED` |

Details:
- **Correlation merge.** Open positions whose correlation with the new symbol is above the threshold, *or unknown*,
  form one bet with it: their open risk plus the new trade's risk must fit `max_risk_per_trade_pct`. A position in
  the same symbol is always in the bet. With the rule on, a new trade without a stop distance is refused while any
  position is open (`CORRELATED_RISK_UNKNOWN`).
- **Drawdown from peak.** The peak used is `max(equity_peak_usd, nav_usd)`; blocked at or beyond the limit.
- **Stale bars.** Daily bars count weekdays strictly between the bar's date and today (ET); exchange holidays count
  as missed bars, which can only trip earlier. Intraday: age >= `max_stale_bars` x interval. Future-dated
  (> 5 min) or unsupported intervals count as stale.
- **Net exposure** is `|long - short|` market value after the order, as % of NAV.
- **Measured Kelly** uses quarter-Kelly style `fractional_kelly_multiplier` on the measured win rate (capped at
  `max_kelly_confidence`) and payoff ratio, independent of `target_price`; with `enforce_trusted_kelly` it never
  exceeds `max_risk_per_trade_pct`. Without both stats (a new desk with no closed trades) only the per-trade risk cap applies, which
  still binds; refusing instead would stop the desk from ever building the stats.
- **Trust.** Supply portfolio inputs (peak, trade outcomes, correlations, measured stats) from your trusted portfolio
  provider, not from the proposing agent. `data_as_of` comes with the proposal: it can only make a proposal fail.
- **Wire format.** The new proposal/portfolio fields are left out of serialized output while unset, so existing
  payloads are byte-for-byte unchanged.

All new fields have a tighten-only direction in `clearfills_firewall.policy_bounds`, so a `clearfills.desk/v1`
overlay can turn rules on and tighten them, but never loosen or turn them off ([DESK_SPEC.md](DESK_SPEC.md)).
