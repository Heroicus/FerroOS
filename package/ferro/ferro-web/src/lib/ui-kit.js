// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5 UI Kit Facade (preserves 100% existing exports + new Studio primitives).

export {
  h,
  clearEl,
  morphNode,
  patchChildren,
  onEvent,
  isSubtreeEqual,
  hasInteractiveControl,
  patchDisplaySubtrees,
} from './dom.js';

export {
  copyText,
  fmtTimestamp,
  exportStamp,
  downloadBlob,
  fmtBytes,
  fmtBitRate,
  fmtSpeedPair,
  fmtDuration,
  fmtHwOffloadRatio,
  renderReceiptBadge,
  renderBadge,
  ponInfo,
} from './ui-format.js';

export {
  renderField,
  renderSelect,
  renderSwitchRow,
  renderButton,
  renderModalActions,
  renderPasswordToggle,
  renderForgeField,
  renderSubHead,
  renderSectionHeader,
  renderCard,
  renderStatTile,
  renderMetricStrip,
  renderToolbar,
  renderEmptyState,
  renderAlert,
  renderDataTable,
  renderTabs,
  renderSegmentedTabs,
  renderDirtyBar,
  renderSignalBars,
  renderRadarGrid,
} from './ui-primitives.js';

export {
  isUserBusyIn,
  preserveUiState,
  createAutoRefresh,
} from './ui-polling.js';
