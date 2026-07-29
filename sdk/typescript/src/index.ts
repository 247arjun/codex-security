export { CodexSecurity } from "./api.js";
export type {
  CodexSecurityMetadata,
  ScanOptions,
  ScanPreflight,
} from "./api.js";
export type { ScanWorkerPhase, ScanWorkerStatus } from "./worker-progress.js";

export {
  AuthenticationRequiredError,
  CodexSecurityError,
  ConfigurationError,
  ContractValidationError,
  IncompleteScanError,
  InvalidTargetError,
  OutputDirectoryError,
  OutputInsideProtectedRootError,
  PluginBootstrapError,
  PluginPythonUnavailableError,
  ScanInterruptedError,
} from "./errors.js";
export type { ProtectedScanPathKind } from "./errors.js";
export { copilotModelConfiguration } from "./config.js";
export type { CodexSecurityConfig, JsonObject, JsonValue } from "./config.js";
export { loadContract, requireScanFile } from "./contract.js";
export type { LoadedContract, ScanExpectation } from "./contract.js";
export type * from "./models.js";
export { ScanResult } from "./result.js";
export type { ScanResultOptions, TurnResultMetadata } from "./result.js";
export {
  bundledPluginRoot,
  cleanupSdkDirectory,
  createIsolatedHome,
  extractPluginZip,
  pluginExecutionEnvironment,
  pluginMetadata,
  PLUGIN_NAME,
  prepareOutputDir,
  resolvePluginPath,
  resolvePluginPython,
  validateOutputDir,
} from "./runtime.js";
export type { PluginPythonOptions, ProcessEnvironment } from "./runtime.js";
export {
  DiffTarget,
  normalizeRepository,
  normalizeTarget,
  repositoryRevision,
  validateMode,
} from "./targets.js";
export type { NormalizedTarget, ScanMode, ScanTarget } from "./targets.js";
export {
  BUNDLED_PLUGIN_VERSION,
  COPILOT_SDK_VERSION,
  VERSION,
} from "./version.js";
