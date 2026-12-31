// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 FTTR Batch & OEM Panels — Thin Compatibility Barrel (Zero Reverse Internal Imports)
// Preserves all 11+ external & CI test re-exports from test_oem_fttr.mjs.

export {
  normalizeOnuId,
  normalizeOemCapabilities,
} from './shared/device-identity.js';

export {
  FTTR_ONU_API,
  FTTR_OEM_API,
  formatPoeWatts,
  poeDetectionLabel,
  renderSubOntLedCard,
  renderSubOntPoeCard,
  renderSubOntIptvCard,
} from './subont-oem-panels.js';

export {
  FTTR_BATCH_API,
  buildBatchPayload,
  summarizeBatchResult,
  renderFttrBatchToolbar,
} from './fttr-batch-bar.js';
