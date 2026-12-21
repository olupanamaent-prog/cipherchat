// Build the Cipher Android APK without Gradle.
// Needs JDK 17+, Android SDK build-tools, an Android platform jar, and Python 3.
// Set ANDROID_HOME (or ANDROID_SDK_ROOT) to your Android SDK folder.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(here, '..', '..');
const distDir = path.join(appRoot, 'dist');
const buildDir = path.join(here, 'build');
const isWindows = process.platform === 'win32';
const exe = (name) => (isWindows ? `${name}.exe` : name);
const versionName = '1.0.0';
const versionCode = '1';

function fail(message) {
  console.error(`\nAndroid build failed: ${message}`);
  process.exit(1);
}

function findSdk() {
  const candidates = [process.env.ANDROID_HOME, process.env.ANDROID_SDK_ROOT];
  if (process.env.LOCALAPPDATA) candidates.push(path.join(process.env.LOCALAPPDATA, 'Android', 'Sdk'));
  candidates.push(path.join(os.homedir(), 'tools', 'android-sdk'));
  candidates.push(path.join(os.homedir(), 'AppData', 'Local', 'Android', 'Sdk'));
  for (const candidate of candidates) {
    if (candidate && fs.existsSync(path.join(candidate, 'build-tools'))) return path.resolve(candidate);
  }
  return null;
}

function latestDir(parent, prefix) {
  if (!fs.existsSync(parent)) return null;
  const names = fs
    .readdirSync(parent)
    .filter((name) => name.startsWith(prefix) && fs.statSync(path.join(parent, name)).isDirectory())
    .sort((a, b) => {
      const na = Number(a.replace(/\D+/g, '')) || 0;
      const nb = Number(b.replace(/\D+/g, '')) || 0;
      return nb - na;
    });
  return names[0] ? path.join(parent, names[0]) : null;
}

const sdk = findSdk();
if (!sdk) fail('Android SDK not found. Set ANDROID_HOME to the SDK folder.');
const buildTools = latestDir(path.join(sdk, 'build-tools'), '');
if (!buildTools) fail('No Android build-tools found in the SDK.');
const platform = latestDir(path.join(sdk, 'platforms'), 'android-');
if (!platform) fail('No Android platform found in the SDK.');
const androidJar = path.join(platform, 'android.jar');
const aapt2 = path.join(buildTools, exe('aapt2'));
const zipalign = path.join(buildTools, exe('zipalign'));
const apksignerJar = path.join(buildTools, 'lib', 'apksigner.jar');
const d8Jar = path.join(buildTools, 'lib', 'd8.jar');
for (const required of [aapt2, zipalign, apksignerJar, d8Jar, androidJar]) {
  if (!fs.existsSync(required)) fail(`Missing build tool: ${required}`);
}

const javaHome = process.env.JAVA_HOME;
const jdkBin = javaHome ? path.join(javaHome, 'bin') : '';
const javac = jdkBin ? path.join(jdkBin, exe('javac')) : exe('javac');
const jarTool = jdkBin ? path.join(jdkBin, exe('jar')) : exe('jar');
const keytool = jdkBin ? path.join(jdkBin, exe('keytool')) : exe('keytool');
const java = jdkBin ? path.join(jdkBin, exe('java')) : exe('java');
const python = process.env.PYTHON || (isWindows ? 'python' : 'python3');

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: here, stdio: 'inherit', ...options });
  if (result.error) fail(`${command}: ${result.error.message}`);
  if (result.status !== 0) fail(`${command} exited with code ${result.status}`);
}

fs.rmSync(buildDir, { recursive: true, force: true });
fs.mkdirSync(path.join(buildDir, 'gen'), { recursive: true });
fs.mkdirSync(path.join(buildDir, 'classes'), { recursive: true });
fs.mkdirSync(path.join(buildDir, 'dex'), { recursive: true });
fs.mkdirSync(distDir, { recursive: true });

console.log(`Using SDK: ${sdk}`);
console.log('1/6 Compiling resources');
const resZip = path.join(buildDir, 'res.zip');
run(aapt2, ['compile', '--dir', path.join(here, 'res'), '-o', resZip]);

const unsignedApk = path.join(buildDir, 'unsigned.apk');
run(aapt2, [
  'link',
  '-o', unsignedApk,
  '-I', androidJar,
  '--manifest', path.join(here, 'AndroidManifest.xml'),
  '-R', resZip,
  '--java', path.join(buildDir, 'gen'),
  '--min-sdk-version', '26',
  '--target-sdk-version', '35',
  '--version-code', versionCode,
  '--version-name', versionName,
  '--auto-add-overlay',
]);

function findJavaFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...findJavaFiles(full));
    else if (entry.name.endsWith('.java')) out.push(full);
  }
  return out;
}

console.log('2/6 Compiling Java');
const javaFiles = [
  ...findJavaFiles(path.join(here, 'java')),
  ...findJavaFiles(path.join(buildDir, 'gen')),
];
const classesDir = path.join(buildDir, 'classes');
run(javac, [
  '-encoding', 'UTF-8',
  '--release', '8',
  '-Xlint:-options',
  '-classpath', androidJar,
  '-d', classesDir,
  ...javaFiles,
]);

console.log('3/6 Building classes.dex');
const classesJar = path.join(buildDir, 'classes.jar');
run(jarTool, ['cf', classesJar, '-C', classesDir, '.']);
const dexDir = path.join(buildDir, 'dex');
run(java, ['-cp', d8Jar, 'com.android.tools.r8.D8', '--lib', androidJar, '--min-api', '26', '--output', dexDir, classesJar]);
const dexFile = path.join(dexDir, 'classes.dex');
if (!fs.existsSync(dexFile)) fail('D8 did not create classes.dex.');

console.log('4/6 Adding dex to the APK');
run(python, [
  '-c',
  "import sys, zipfile\nz = zipfile.ZipFile(sys.argv[1], 'a', zipfile.ZIP_DEFLATED)\nz.write(sys.argv[2], 'classes.dex')\nz.close()\n",
  unsignedApk,
  dexFile,
]);

console.log('5/6 Aligning and signing');
const alignedApk = path.join(buildDir, 'aligned.apk');
run(zipalign, ['-f', '-p', '4', unsignedApk, alignedApk]);

const keystore = path.join(here, 'cipher-debug.keystore');
if (!fs.existsSync(keystore)) {
  console.log('Creating a local debug signing key (cipher-debug.keystore)...');
  run(keytool, [
    '-genkeypair', '-noprompt',
    '-keystore', keystore,
    '-storepass', 'android',
    '-alias', 'cipherdebug',
    '-keypass', 'android',
    '-keyalg', 'RSA',
    '-keysize', '2048',
    '-validity', '10000',
    '-dname', 'CN=Cipher Debug, OU=Chat, O=Cipher, L=Local, ST=Local, C=US',
  ]);
}

const finalApk = path.join(distDir, `Cipher-${versionName}-android.apk`);
fs.rmSync(finalApk, { force: true });
run(java, [
  '-jar', apksignerJar,
  'sign',
  '--ks', keystore,
  '--ks-key-alias', 'cipherdebug',
  '--ks-pass', 'pass:android',
  '--key-pass', 'pass:android',
  '--out', finalApk,
  alignedApk,
]);

console.log('6/6 Verifying signature');
run(java, ['-jar', apksignerJar, 'verify', '--verbose', '--print-certs', finalApk]);
const size = (fs.statSync(finalApk).size / (1024 * 1024)).toFixed(2);
console.log(`\nBuilt ${finalApk} (${size} MB)`);
