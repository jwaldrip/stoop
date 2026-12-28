var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __commonJS = (cb, mod) => function __require() {
  try {
    return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
  } catch (e) {
    throw mod = 0, e;
  }
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));

// node_modules/shebang-regex/index.js
var require_shebang_regex = __commonJS({
  "node_modules/shebang-regex/index.js"(exports2, module2) {
    "use strict";
    module2.exports = /^#!(.*)/;
  }
});

// node_modules/shebang-command/index.js
var require_shebang_command = __commonJS({
  "node_modules/shebang-command/index.js"(exports2, module2) {
    "use strict";
    var shebangRegex = require_shebang_regex();
    module2.exports = (string = "") => {
      const match = string.match(shebangRegex);
      if (!match) {
        return null;
      }
      const [path4, argument] = match[0].replace(/#! ?/, "").split(" ");
      const binary = path4.split("/").pop();
      if (binary === "env") {
        return argument;
      }
      return argument ? `${binary} ${argument}` : binary;
    };
  }
});

// src/lib/shim-core.js
var import_node_child_process = require("node:child_process");
var import_node_fs = require("node:fs");
var import_node_path = __toESM(require("node:path"), 1);

// node_modules/cross-spawn/src/index.js
var import_child_process = __toESM(require("child_process"), 1);

// node_modules/cross-spawn/src/parse.js
var import_path2 = __toESM(require("path"), 1);

// node_modules/cross-spawn/src/util/command.js
var import_fs = __toESM(require("fs"), 1);
var import_path = __toESM(require("path"), 1);
var import_url = __toESM(require("url"), 1);

// node_modules/path-key/index.js
function pathKey(options = {}) {
  const {
    env = process.env,
    platform = process.platform
  } = options;
  if (platform !== "win32") {
    return "PATH";
  }
  return Object.keys(env).reverse().find((key) => key.toUpperCase() === "PATH") || "Path";
}

// node_modules/cross-spawn/src/util/command.js
var isWin = process.platform === "win32";
var pathSeparatorRegExp = isWin ? /[\\/]/ : /\//;
var defaultPathExt = ".EXE;.CMD;.BAT;.COM";
function isUrl(value) {
  return value != null && typeof value === "object" && typeof value.href === "string" && typeof value.protocol === "string";
}
function getCwd(options) {
  if (isUrl(options.cwd)) {
    return options.cwd.protocol === "file:" ? import_url.default.fileURLToPath(options.cwd.href) : null;
  }
  return options.cwd ?? process.cwd();
}
function getSearchDirs(command, cwd, env) {
  if (pathSeparatorRegExp.test(command)) {
    return [""];
  }
  const pathEnv = env[pathKey({ env })] || process.env[pathKey()] || "";
  const pathEntries = pathEnv.split(import_path.default.delimiter);
  return isWin ? [cwd, ...pathEntries] : pathEntries;
}
function getPathExt(env) {
  const key = Object.keys(env).find((name) => name.toUpperCase() === "PATHEXT");
  return (key && env[key] || process.env.PATHEXT || defaultPathExt).split(import_path.default.delimiter);
}
function getExtensions(command, pathExt, withoutPathExt) {
  if (!isWin || withoutPathExt) {
    return [""];
  }
  return import_path.default.basename(command).includes(".") && pathExt[0] !== "" ? ["", ...pathExt] : pathExt;
}
function isExecutable(file, pathExt, withoutPathExt) {
  const stat = import_fs.default.statSync(file, { throwIfNoEntry: false });
  if (!stat || !stat.isFile()) {
    return false;
  }
  if (!isWin) {
    try {
      import_fs.default.accessSync(file, import_fs.default.constants.X_OK);
      return true;
    } catch {
      return false;
    }
  }
  return withoutPathExt || pathExt.some((ext) => ext === "" || file.toLowerCase().endsWith(ext.toLowerCase()));
}
function resolveCommandAttempt(parsed, withoutPathExt) {
  const cwd = getCwd(parsed.options);
  if (cwd == null) {
    return void 0;
  }
  const env = parsed.options.env || process.env;
  const pathExt = getPathExt(env);
  const extensions = getExtensions(parsed.command, pathExt, withoutPathExt);
  for (const dir of getSearchDirs(parsed.command, cwd, env)) {
    const base = import_path.default.resolve(cwd, dir.replace(/^"(.*)"$/, "$1"), parsed.command);
    const file = extensions.map((ext) => base + ext).find((candidate) => isExecutable(candidate, pathExt, withoutPathExt));
    if (file) {
      return file;
    }
  }
  return void 0;
}
function resolveCommand(parsed) {
  return resolveCommandAttempt(parsed) || resolveCommandAttempt(parsed, true);
}

// node_modules/cross-spawn/src/util/escape.js
var metaCharsRegExp = /([()\][!^"`<>&|;, *?])/g;
function escapePercent(arg) {
  return arg.replace(/%/g, "%%cd:~,%");
}
function quoteArgument(arg, escapedQuote) {
  let quoted = '"';
  let backslashes = 0;
  for (const char of arg) {
    if (char === "\\") {
      backslashes += 1;
      continue;
    }
    if (char === '"') {
      quoted += "\\".repeat(backslashes * 2) + escapedQuote;
    } else {
      quoted += "\\".repeat(backslashes) + char;
    }
    backslashes = 0;
  }
  return `${quoted}${"\\".repeat(backslashes * 2)}"`;
}
function escapeCommand(arg) {
  return `"${arg}"`;
}
function escapeArgument(arg) {
  arg = `${arg}`;
  arg = quoteArgument(arg, '\\"');
  arg = arg.replace(metaCharsRegExp, "^$1");
  arg = escapePercent(arg);
  return arg;
}
function escapeBatchArgument(arg) {
  arg = `${arg}`;
  arg = quoteArgument(arg, '""');
  arg = escapePercent(arg);
  return arg;
}

// node_modules/cross-spawn/src/util/validate.js
var lineBreakRegExp = /[\r\n]/;
var doubleQuoteRegExp = /"/;
var caretOrPercentRegExp = /[\^%]/;
var trailingDotOrWhitespaceRegExp = /[.\s]$/;
function createInvalidValueError(message) {
  return Object.assign(new TypeError(message), { code: "ERR_INVALID_ARG_VALUE" });
}
function assertValidCommand(command) {
  if (lineBreakRegExp.test(command)) {
    throw createInvalidValueError("The command cannot contain line breaks on Windows");
  }
  if (doubleQuoteRegExp.test(command)) {
    throw createInvalidValueError("The command cannot contain double quotes on Windows, pass its path without quotes");
  }
  if (caretOrPercentRegExp.test(command)) {
    throw createInvalidValueError("The command and the file it resolves to cannot contain ^ or % on Windows");
  }
  if (trailingDotOrWhitespaceRegExp.test(command)) {
    throw createInvalidValueError("The command cannot end with a dot or whitespace on Windows");
  }
}
function assertValidArgument(arg) {
  if (lineBreakRegExp.test(`${arg}`)) {
    throw createInvalidValueError("Arguments cannot contain line breaks when executed through cmd.exe");
  }
}

// node_modules/cross-spawn/src/util/shebang.js
var import_fs2 = __toESM(require("fs"), 1);
var import_shebang_command = __toESM(require_shebang_command(), 1);
function readShebang(command) {
  const size = 150;
  const buffer = Buffer.alloc(size);
  let fd;
  let bytesRead = 0;
  try {
    fd = import_fs2.default.openSync(command, "r");
    bytesRead = import_fs2.default.readSync(fd, buffer, 0, size, 0);
  } catch (e) {
  } finally {
    if (fd !== void 0) {
      try {
        import_fs2.default.closeSync(fd);
      } catch (e) {
      }
    }
  }
  return (0, import_shebang_command.default)(buffer.subarray(0, bytesRead).toString());
}

// node_modules/cross-spawn/src/parse.js
var isWin2 = process.platform === "win32";
var isExecutableRegExp = /\.(?:com|exe)$/i;
var isBatchFileRegExp = /\.(?:bat|cmd)$/i;
function resolveFiles(parsed) {
  parsed.commandFile = resolveCommand(parsed);
  parsed.executableFile = parsed.commandFile;
  const shebang = parsed.commandFile && readShebang(parsed.commandFile);
  if (shebang) {
    parsed.args.unshift(parsed.commandFile);
    parsed.command = shebang;
    parsed.executableFile = resolveCommand(parsed);
  }
}
function isBatchFile(file) {
  return Boolean(file) && isBatchFileRegExp.test(file);
}
function parseNonShell(parsed) {
  if (!isWin2) {
    return parsed;
  }
  assertValidCommand(parsed.command);
  resolveFiles(parsed);
  if (!parsed.commandFile) {
    return parsed;
  }
  [parsed.command, parsed.commandFile, parsed.executableFile].filter(Boolean).forEach((file) => assertValidCommand(file));
  const needsShell = !isExecutableRegExp.test(parsed.executableFile);
  if (parsed.options.forceShell || needsShell) {
    parsed.command = import_path2.default.normalize(parsed.command);
    parsed.args.forEach((arg) => assertValidArgument(arg));
    if (isBatchFile(parsed.executableFile)) {
      parsed.command = escapeCommand(parsed.executableFile);
      parsed.args = parsed.args.map((arg) => escapeBatchArgument(arg));
    } else {
      parsed.command = escapeCommand(parsed.command);
      parsed.args = parsed.args.map((arg) => escapeArgument(arg));
    }
    const shellCommand = [parsed.command].concat(parsed.args).join(" ");
    parsed.args = ["/d", "/q", "/e:on", "/v:off", "/s", "/c", `"${shellCommand}"`];
    parsed.command = process.env.comspec || "cmd.exe";
    parsed.options.windowsVerbatimArguments = true;
  }
  return parsed;
}
function parse(command, args, options) {
  if (args && !Array.isArray(args)) {
    options = args;
    args = null;
  }
  args = args ? args.slice(0) : [];
  options = Object.assign({}, options);
  const parsed = {
    command,
    args,
    options,
    commandFile: void 0,
    executableFile: void 0,
    original: {
      command,
      args
    }
  };
  return options.shell ? parsed : parseNonShell(parsed);
}

// node_modules/cross-spawn/src/index.js
function spawnSync(command, args, options) {
  const parsed = parse(command, args, options);
  return import_child_process.default.spawnSync(parsed.command, parsed.args, parsed.options);
}

// src/lib/log.js
function safe(value) {
  return String(value).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, " ").replace(/::/g, ": :").replace(/##\[/g, "#%23[");
}

// src/lib/shim-core.js
var values = /* @__PURE__ */ new Set([
  "--key",
  "--root",
  "--store",
  "--restore",
  "--outputs-store",
  "--grace",
  "--env",
  "--ignore",
  "--ignore-env",
  "--env-mention-ignore",
  "--identity-env",
  "--max-age",
  "--observer",
  "--probe",
  "--sync",
  "--status-fd"
]);
var noRun = /* @__PURE__ */ new Set([
  "summary",
  "prune",
  "pull",
  "push",
  "forget",
  "status",
  "ls",
  "plan",
  "mcp",
  "report",
  "help",
  "version",
  "-h",
  "--help",
  "-V",
  "--version"
]);
function enabled(value = "") {
  const trimmed = value.replace(new RegExp("^\\p{White_Space}+|\\p{White_Space}+$", "gu"), "").replace(/[A-Z]/g, (char) => char.toLowerCase());
  return !["", "0", "false", "no", "off"].includes(trimmed);
}
function isFile(file) {
  try {
    return (0, import_node_fs.statSync)(file).isFile();
  } catch {
    return false;
  }
}
function resolveWindows(command, env) {
  if (!command) return null;
  const executable = import_node_path.default.win32.extname(command) ? command : `${command}.exe`;
  if (/[\\/]/.test(executable) || import_node_path.default.win32.isAbsolute(executable)) {
    const candidate = import_node_path.default.win32.resolve(executable);
    return isFile(candidate) ? candidate : null;
  }
  const system = env.SystemRoot || env.SYSTEMROOT || env.WINDIR || env.windir;
  const paths = [
    ...system ? [import_node_path.default.win32.join(system, "System32"), system] : [],
    ...(env.PATH || env.Path || env.path || "").split(";")
  ];
  for (const dir of paths) {
    if (!import_node_path.default.win32.isAbsolute(dir)) continue;
    const candidate = import_node_path.default.win32.join(dir, executable);
    if (isFile(candidate)) return candidate;
  }
  return null;
}
function findBash(env) {
  if (process.platform === "win32") {
    for (const dir of (env.PATH || env.Path || env.path || "").split(";")) {
      if (!import_node_path.default.win32.isAbsolute(dir) || /\\windows\\system32|\\windowsapps/i.test(dir)) continue;
      const candidate = import_node_path.default.win32.join(dir, "bash.exe");
      if (isFile(candidate)) return candidate;
    }
  }
  return "bash";
}
function childEnvironment(env) {
  const child = { ...env };
  delete child.STOOP_SHIM_BASH;
  for (const [name, helper] of [
    ["NODE_OPTIONS", "STOOP_SHIM_NODE_OPTIONS"],
    ["NODE_V8_COVERAGE", "STOOP_SHIM_NODE_V8_COVERAGE"]
  ]) {
    if (Object.hasOwn(child, helper)) {
      if (child[helper]) child[name] = child[helper];
      else delete child[name];
      delete child[helper];
    }
  }
  return child;
}
function recordFailure(env) {
  if (!env.RUNNER_TEMP || enabled(env.STOOP_OFF) || enabled(env.STOOP_NO_RECORD)) return;
  try {
    const directory = import_node_path.default.join(env.RUNNER_TEMP, "stoop");
    (0, import_node_fs.mkdirSync)(directory, { recursive: true });
    (0, import_node_fs.writeFileSync)(import_node_path.default.join(directory, "shim-failed"), "");
  } catch {
  }
}
function shellExitStatus(status2, bash, platform = process.platform) {
  if (platform === "win32" && bash && status2 !== 0 && (status2 & 255) === 0) {
    console.error(`stoop: the command exited ${status2}, which bash would report as 0; exiting 1`);
    return 1;
  }
  return status2;
}
function runShim(argv, env = process.env) {
  if (argv.length === 0) return 0;
  const first = argv[0];
  if (first === "explain") {
    console.log("stoop: would run: stoop is not installed");
    return 1;
  }
  if (first === "store") return ["verify", "attest"].includes(argv[1]) ? 1 : 0;
  if (first === "ci" || first === "check") {
    console.error(`stoop: cannot run ${first}: stoop is not installed`);
    return 1;
  }
  if (first === "plan" && argv.includes("--ci")) {
    console.error("stoop: cannot plan CI: stoop is not installed; running all work");
    return 0;
  }
  if (noRun.has(first)) return 0;
  const shell = first === "sh";
  let i = first === "run" || shell ? 1 : 0;
  while (i < argv.length) {
    if (argv[i] === "--") {
      i++;
      break;
    }
    if (values.has(argv[i])) {
      i += Math.min(2, argv.length - i);
      continue;
    }
    if (argv[i].startsWith("--")) {
      i++;
      continue;
    }
    break;
  }
  if (i === argv.length) {
    console.error(shell ? "stoop: sh needs a script path" : "stoop: nothing to run");
    return 2;
  }
  const args = argv.slice(i);
  if (shell) args.unshift(findBash(env), "--noprofile", "--norc", "-eo", "pipefail", "--");
  const command = args.shift();
  const resolved = process.platform === "win32" ? resolveWindows(command, env) : command;
  let status2;
  const onSignal = () => {
  };
  process.on("SIGINT", onSignal);
  if (process.platform === "win32") process.on("SIGBREAK", onSignal);
  try {
    if (!resolved) throw new Error("not found");
    const spawn = process.platform === "win32" && /\.(?:cmd|bat)$/i.test(resolved) ? spawnSync : import_node_child_process.spawnSync;
    const result = spawn(resolved, args, { stdio: "inherit", env: childEnvironment(env), windowsHide: true });
    if (result.error) throw result.error;
    status2 = result.status ?? 1;
  } catch {
    console.error(`stoop: cannot run ${safe(command)}`);
    status2 = 127;
  } finally {
    process.removeListener("SIGINT", onSignal);
    if (process.platform === "win32") process.removeListener("SIGBREAK", onSignal);
  }
  if (status2 !== 0) recordFailure(env);
  return status2;
}

// src/shim.js
var status = runShim(process.argv.slice(2));
process.exit(shellExitStatus(status, process.env.STOOP_SHIM_BASH === "1"));
