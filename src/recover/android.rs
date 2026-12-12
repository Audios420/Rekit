//! Android apps: .apk, .aab (App Bundle), .xapk/.apks/.apkm (split APK
//! bundles) and bare .dex files.
//!
//! The Java/Kotlin side is decompiled by jadx into an Android Studio (Gradle)
//! project, with the manifest and resources decoded. apktool, when installed,
//! adds smali and a project `apktool b` rebuilds. Then the parts that are not
//! Java are routed to what can read them:
//!
//! - Unity (Mono): the C# DLLs go to ILSpy; Unity IL2CPP: libil2cpp.so and
//!   global-metadata.dat are pulled out for Il2CppDumper.
//! - Xamarin / .NET MAUI: the assemblies (also from compressed assembly
//!   stores) go to ILSpy.
//! - React Native: the JavaScript bundle comes out as is; a Hermes bytecode
//!   bundle goes to hermes-dec when installed.
//! - Flutter: libapp.so (compiled Dart) is pulled out for blutter.
//! - Cordova / Capacitor / Ionic: the web app in assets/ is the original code.
//! - The app's own native libraries (.so) go to rekit's native decompiler.
//!
//! main.rs does the ILSpy and native steps (they share `rekit export`).

use super::axml::{self, Manifest};
use super::{find_tool, safe_rel, Item, Outcome, Status, Writer, MAX_ONE};
use crate::zip::Zip;
use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Container {
    Apk,
    /// Android App Bundle (what's uploaded to Google Play).
    Aab,
    /// A zip of split APKs: .xapk, .apks, .apkm.
    Bundle,
    /// One Dalvik executable.
    Dex,
}

impl Container {
    pub fn key(self) -> &'static str {
        match self {
            Container::Apk => "android-apk",
            Container::Aab => "android-aab",
            Container::Bundle => "android-split-apks",
            Container::Dex => "android-dex",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Container::Apk => "Android app (.apk)",
            Container::Aab => "Android App Bundle (.aab)",
            Container::Bundle => "Android split-APK bundle (.xapk/.apks)",
            Container::Dex => "Android Dalvik executable (.dex)",
        }
    }
}

/// The code an app is written in, beyond Java/Kotlin.
#[derive(Debug, Clone, PartialEq)]
pub enum Framework {
    UnityMono,
    UnityIl2Cpp,
    Flutter { debug: bool },
    ReactNative { hermes: bool },
    Xamarin,
    Cordova { dir: String },
    Godot,
    Cocos,
    Kivy,
}

impl Framework {
    pub fn name(&self) -> &'static str {
        match self {
            Framework::UnityMono => "Unity (Mono)",
            Framework::UnityIl2Cpp => "Unity (IL2CPP)",
            Framework::Flutter { .. } => "Flutter",
            Framework::ReactNative { hermes: true } => "React Native (Hermes)",
            Framework::ReactNative { hermes: false } => "React Native",
            Framework::Xamarin => "Xamarin / .NET MAUI",
            Framework::Cordova { .. } => "Cordova / Capacitor (web app)",
            Framework::Godot => "Godot",
            Framework::Cocos => "Cocos",
            Framework::Kivy => "Kivy (Python)",
        }
    }
}

/// What's inside an Android file, read without running anything.
#[derive(Debug, Clone, PartialEq)]
pub struct Scan {
    pub container: Container,
    pub manifest: Manifest,
    pub frameworks: Vec<Framework>,
    pub kotlin: bool,
    pub dex_files: usize,
    /// CPU types the native libraries are built for (arm64-v8a, x86_64...).
    pub abis: Vec<String>,
    /// The app's own native libraries (file names), not engine/runtime ones.
    pub app_libs: Vec<String>,
    /// Every native library name.
    pub all_libs: Vec<String>,
    /// For bundles: the APKs inside.
    pub apks: Vec<String>,
}

impl Scan {
    /// The language most of the app's own code is in, and how close it comes back.
    pub fn primary(&self) -> (&'static str, super::Fidelity) {
        use super::Fidelity::*;
        // Godot, Cocos and Kivy scripts aren't decompiled by rekit (the notes say
        // what to use), so they don't set the headline.
        let main = self.frameworks.iter().find_map(|f| match f {
            Framework::UnityMono | Framework::Xamarin => Some(("C#", NearOriginal)),
            Framework::UnityIl2Cpp => Some(("C (from IL2CPP)", Reconstruction)),
            Framework::Flutter { .. } => Some(("Dart (compiled)", Reconstruction)),
            Framework::ReactNative { hermes: true } => {
                Some(("JavaScript (Hermes bytecode)", Reconstruction))
            }
            Framework::ReactNative { hermes: false } | Framework::Cordova { .. } => {
                Some(("JavaScript", Original))
            }
            Framework::Godot | Framework::Cocos | Framework::Kivy => Option::None,
        });
        if let Some(m) = main {
            return m;
        }
        if self.kotlin {
            ("Kotlin/Java (as Java)", NearOriginal)
        } else {
            ("Java", NearOriginal)
        }
    }

    /// For reconstructions, what comes back (the generic text talks about C).
    pub fn explain(&self) -> Option<&'static str> {
        let main = self
            .frameworks
            .iter()
            .find(|f| !matches!(f, Framework::Godot | Framework::Cocos | Framework::Kivy))?;
        Some(match main {
            Framework::ReactNative { hermes: true } => {
                "The JavaScript was compiled to Hermes bytecode. Decompiled, the app's logic, strings and property \
                 names are all there, but local variables come back as registers (r0, r1) and loops as jumps, so it \
                 reads like assembly written in JavaScript. The Java/Kotlin shell comes back as near-original Java."
            }
            Framework::Flutter { debug: false } => {
                "Flutter compiled the Dart code to machine code (libapp.so), and no tool turns that back into Dart. \
                 rekit gives back the Java/Kotlin shell as near-original Java, the assets as they were, and libapp.so \
                 for blutter, which recovers class and function names and annotated assembly."
            }
            Framework::UnityIl2Cpp => {
                "IL2CPP compiled the game's C# to machine code. Il2CppDumper gets back every class, method and field \
                 name and signature from global-metadata.dat, but method bodies only come back as decompiled C. \
                 The Java shell comes back as near-original Java."
            }
            _ => return None,
        })
    }

    pub fn describe(&self) -> String {
        let mut s = self.container.label().to_string();
        if let Some(p) = &self.manifest.package {
            s.push_str(&format!(": {p}"));
            if let Some(v) = &self.manifest.version_name {
                s.push_str(&format!(" {v}"));
            }
        }
        let fw: Vec<&str> = self.frameworks.iter().map(Framework::name).collect();
        let lang = if self.kotlin { "Kotlin/Java" } else { "Java" };
        if fw.is_empty() {
            s.push_str(&format!(", {lang}"));
        } else {
            s.push_str(&format!(", {} with a {lang} shell", fw.join(" + ")));
        }
        s
    }

    pub fn notes(&self) -> Vec<String> {
        let mut n = Vec::new();
        if self.kotlin && self.frameworks.is_empty() {
            n.push(
                "Written (at least partly) in Kotlin. jadx turns Kotlin bytecode into Java that does the same thing; \
                 class, method and field names survive, but Kotlin-only syntax (data classes, coroutines, extension \
                 functions) comes back as the Java it compiles to."
                    .into(),
            );
        }
        if let Some(l) = &self.manifest.launcher {
            n.push(format!("Starts at the activity {l}."));
        }
        if let Some(s) = &self.manifest.min_sdk {
            n.push(format!(
                "Runs on Android API {s}+{}.",
                self.manifest
                    .target_sdk
                    .as_ref()
                    .map(|t| format!(", targets API {t}"))
                    .unwrap_or_default()
            ));
        }
        for f in &self.frameworks {
            n.push(match f {
                Framework::UnityMono => "Unity game (Mono): the game's C# is in Assembly-CSharp.dll, which ILSpy decompiles to near-original C#.".into(),
                Framework::UnityIl2Cpp => "Unity game built with IL2CPP: the C# was compiled to native code (libil2cpp.so), so no C# comes back. \
                     Il2CppDumper with global-metadata.dat recovers every class, method and field name; rekit pulls both files out for it.".into(),
                Framework::Flutter { debug: false } => "Flutter app: the Dart code is compiled to ARM machine code in libapp.so. No tool gives back Dart source; \
                     blutter (https://github.com/worawit/blutter) recovers class and function names and annotated assembly.".into(),
                Framework::Flutter { debug: true } => "Flutter debug build: the Dart code is in kernel_blob.bin (Dart kernel, not machine code), which keeps names and structure.".into(),
                Framework::ReactNative { hermes: true } => "React Native app compiled to Hermes bytecode: hermes-dec (`pip install hermes-dec`) turns it into readable but low-level JavaScript.".into(),
                Framework::ReactNative { hermes: false } => "React Native app: the JavaScript bundle is the app's code, as Metro bundled (and usually minified) it.".into(),
                Framework::Xamarin => "Xamarin / .NET MAUI app: the C# is in .NET assemblies, which ILSpy decompiles to near-original C#.".into(),
                Framework::Cordova { dir } => format!("Web app (Cordova/Capacitor/Ionic): {dir}/ holds the original HTML, CSS and JavaScript."),
                Framework::Godot => "Godot game: the scripts are in the .pck in assets/; gdsdecomp (GDRE Tools) turns it back into a Godot project.".into(),
                Framework::Cocos => "Cocos game: the Lua/JavaScript scripts are in assets/ (sometimes encrypted as .luac/.jsc).".into(),
                Framework::Kivy => "Kivy app: the Python code is packed in the app's private.tar / .mp3-named archive in assets/.".into(),
            });
        }
        if !self.app_libs.is_empty() {
            let shown: Vec<&str> = self.app_libs.iter().take(8).map(String::as_str).collect();
            n.push(format!(
                "Native code of its own ({}{}) for {}: rekit's built-in decompiler reads the x86/x86_64 copies; ARM copies need Ghidra.",
                shown.join(", "),
                if self.app_libs.len() > 8 {
                    format!(" and {} more", self.app_libs.len() - 8)
                } else {
                    String::new()
                },
                if self.abis.is_empty() { "?".into() } else { self.abis.join(", ") }
            ));
        }
        n
    }
}

// ------------------------------------------------------------------ reading

pub fn is_dex(data: &[u8]) -> bool {
    data.len() >= 0x70 && data.starts_with(b"dex\n") && data[7] == 0
}

const HERMES_MAGIC: [u8; 8] = [0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f];

pub fn is_hermes(data: &[u8]) -> bool {
    data.starts_with(&HERMES_MAGIC)
}

/// The APKs (or the one archive) whose entries make up the app, as named byte buffers.
struct Archives<'a> {
    list: Vec<(String, Cow<'a, [u8]>)>,
}

/// Most a split APK inside a bundle may be.
const MAX_INNER: usize = 2 << 30;

fn container_of(z: &Zip) -> Option<Container> {
    let has = |n: &str| z.entries.iter().any(|e| e.name == n);
    if has("AndroidManifest.xml")
        && z.entries.iter().any(|e| {
            (e.name.starts_with("classes") && e.name.ends_with(".dex"))
                || e.name == "resources.arsc"
        })
    {
        return Some(Container::Apk);
    }
    if has("BundleConfig.pb")
        || z.entries
            .iter()
            .any(|e| e.name.ends_with("/manifest/AndroidManifest.xml"))
    {
        return Some(Container::Aab);
    }
    let apks = z
        .entries
        .iter()
        .filter(|e| e.name.to_lowercase().ends_with(".apk") && !e.is_dir())
        .count();
    if apks > 0
        && (has("manifest.json")
            || has("toc.pb")
            || has("info.json")
            || has("icon.png")
            || z.entries
                .iter()
                .all(|e| e.name.to_lowercase().ends_with(".apk") || !e.name.contains('/')))
    {
        return Some(Container::Bundle);
    }
    None
}

/// Entry names as they'd be in a plain APK: an .aab's `base/dex/classes.dex`
/// becomes `classes.dex`, `base/lib/...` becomes `lib/...`.
fn normalize(c: Container, name: &str) -> Option<String> {
    if c != Container::Aab {
        return Some(name.to_string());
    }
    let (_module, rest) = name.split_once('/')?;
    Some(if let Some(r) = rest.strip_prefix("dex/") {
        r.to_string()
    } else if let Some(r) = rest.strip_prefix("root/") {
        r.to_string()
    } else if let Some(r) = rest.strip_prefix("manifest/") {
        format!("aab-manifest/{r}")
    } else {
        rest.to_string()
    })
}

/// Big-to-small: the base APK first (it holds the code), config splits after.
fn order_apks(names: &mut [String]) {
    names.sort_by_key(|n| {
        let l = n.to_lowercase();
        let base = l.ends_with("base.apk")
            || l.contains("base-master")
            || !l.contains("config") && !l.contains("split");
        (!base, l)
    });
}

impl<'a> Archives<'a> {
    fn open(data: &'a [u8], c: Container) -> Result<Archives<'a>, String> {
        let mut list = Vec::new();
        match c {
            Container::Apk | Container::Aab => list.push((String::new(), Cow::Borrowed(data))),
            Container::Dex => {}
            Container::Bundle => {
                let z = Zip::open(data)?;
                let mut names: Vec<String> = z
                    .entries
                    .iter()
                    .filter(|e| e.name.to_lowercase().ends_with(".apk") && !e.is_dir())
                    .map(|e| e.name.clone())
                    .collect();
                order_apks(&mut names);
                for n in names.into_iter().take(64) {
                    let e = z.entries.iter().find(|e| e.name == n).unwrap();
                    if let Ok(b) = z.read(e, MAX_INNER) {
                        list.push((n, Cow::Owned(b)));
                    }
                }
            }
        }
        Ok(Archives { list })
    }
}

/// Every file in the app, by normalized name: (archive index, entry name).
struct Files<'a> {
    zips: Vec<Zip<'a>>,
    names: Vec<(String, usize, String)>,
}

impl<'a> Files<'a> {
    fn new(ar: &'a Archives, c: Container) -> Files<'a> {
        let mut zips = Vec::new();
        let mut names = Vec::new();
        for (_, bytes) in &ar.list {
            if let Ok(z) = Zip::open(bytes) {
                let i = zips.len();
                for e in &z.entries {
                    if e.is_dir() {
                        continue;
                    }
                    if let Some(n) = normalize(c, &e.name) {
                        names.push((n, i, e.name.clone()));
                    }
                }
                zips.push(z);
            }
        }
        Files { zips, names }
    }
    fn has(&self, n: &str) -> bool {
        self.names.iter().any(|(m, _, _)| m == n)
    }
    fn any(&self, f: impl Fn(&str) -> bool) -> bool {
        self.names.iter().any(|(m, _, _)| f(m))
    }
    fn matching(&self, f: impl Fn(&str) -> bool) -> Vec<&(String, usize, String)> {
        self.names.iter().filter(|(m, _, _)| f(m)).collect()
    }
    fn read(&self, entry: &(String, usize, String)) -> Result<Vec<u8>, String> {
        let z = &self.zips[entry.1];
        let e = z
            .entries
            .iter()
            .find(|e| e.name == entry.2)
            .ok_or("entry vanished")?;
        z.read(e, MAX_ONE)
    }
    fn get(&self, n: &str) -> Option<Vec<u8>> {
        let e = self.names.iter().find(|(m, _, _)| m == n)?;
        self.read(e).ok()
    }
}

/// `lib/<abi>/<name>.so` -> (abi, name)
fn lib_parts(n: &str) -> Option<(&str, &str)> {
    let rest = n.strip_prefix("lib/")?;
    let (abi, file) = rest.split_once('/')?;
    (file.ends_with(".so") && !file.contains('/')).then_some((abi, file))
}

/// Native libraries that come from an engine, runtime or common library, not the app's own code.
pub fn is_runtime_lib(name: &str) -> bool {
    let n = name
        .trim_start_matches("lib")
        .trim_end_matches(".so")
        .to_lowercase();
    const EXACT: &[&str] = &[
        "c++_shared",
        "flutter",
        "app",
        "unity",
        "il2cpp",
        "main",
        "mono",
        "monosgen-2.0",
        "monodroid",
        "xamarin-app",
        "xamarin-debug-app-helper",
        "hermes",
        "jsc",
        "jscexecutor",
        "fbjni",
        "folly_json",
        "folly_runtime",
        "glog",
        "glog_init",
        "yoga",
        "jsi",
        "jsinspector",
        "jnidispatch",
        "sqlite3",
        "sqlcipher",
        "realm-jni",
        "gdx",
        "gdx-box2d",
        "gdx-freetype",
        "cocos2djs",
        "cocos2dlua",
        "cocos2dcpp",
        "godot_android",
        "python3",
        "sdl2",
        "openal",
        "fmod",
        "fmodl",
        "crashlytics",
        "crashlytics-common",
        "crashlytics-handler",
        "crashlytics-trampoline",
        "sentry",
        "sentry-android",
        "conscrypt_jni",
        "tensorflowlite_jni",
        "barhopper_v3",
        "image_processing_util_jni",
        "imagepipeline",
        "native-imagetranscoder",
        "native-filters",
        "static-webp",
        "gifimage",
        "skiasharp",
        "harfbuzzsharp",
        "e_sqlite3",
        "mmkv",
        "datastore_shared_counter",
        "toolChecker",
        "pl_droidsonroids_gif",
        "rive-android",
        "lottie",
        "avutil",
        "avcodec",
        "avformat",
        "swscale",
        "swresample",
        "avfilter",
        "opus",
        "vpx",
        "webrtc",
        "jingle_peerconnection_so",
        "mapbox-gl",
        "gnustl_shared",
        "stlport_shared",
        "openh264",
        "secure-sqlite",
        "bugsnag-ndk",
        "bugsnag-plugin-android-anr",
        "appcenter-crashes",
        "ffmpegkit",
        "ffmpegkit_abidetect",
        "zstd",
        "brotli",
        "omp",
        "pytorch_jni",
        "fbjni_lite",
        "aot-app.dll",
    ];
    const PREFIX: &[&str] = &[
        "react",
        "hermes",
        "folly",
        "jsi",
        "fabric",
        "turbomodule",
        "rn",
        "expo",
        "reanimated",
        "worklets",
        "gesturehandler",
        "aot-",
        "system.",
        "mono-",
        "xa-",
        "unity",
        "il2cpp",
        "firebase",
        "crashlytics",
        "sentry",
        "flipper",
        "skia",
        "realm",
        "tensorflow",
        "tflite",
        "mlkit",
        "opencv_",
        "avcodec",
        "avformat",
        "avutil",
        "c++",
        "google",
        "gms",
        "play-",
        "gdx",
        "cocos",
        "python",
        "sdl",
        "fmod",
        "vlc",
        "mapbox",
        "rrc_",
        "runtimeexecutor",
        "uimanagerjni",
        "mapbufferjni",
        "jscinstance",
        "jscruntime",
        "yoga",
        "turbomodulejsijni",
        "glog",
        "double-conversion",
        "boost",
        "event",
        "fb",
        "logger",
        "jsc",
        "v8",
        "j2v8",
    ];
    EXACT.contains(&n.as_str()) || PREFIX.iter().any(|p| n.starts_with(p))
}

/// Read what an Android file holds. None if it isn't one.
pub fn scan(data: &[u8]) -> Option<Scan> {
    if is_dex(data) {
        return Some(Scan {
            container: Container::Dex,
            manifest: Manifest::default(),
            frameworks: Vec::new(),
            kotlin: dex_mentions(data, b"Lkotlin/"),
            dex_files: 1,
            abis: Vec::new(),
            app_libs: Vec::new(),
            all_libs: Vec::new(),
            apks: Vec::new(),
        });
    }
    if !(data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06")) {
        return None;
    }
    let z = Zip::open(data).ok()?;
    let c = container_of(&z)?;
    let ar = Archives::open(data, c).ok()?;
    let f = Files::new(&ar, c);
    if c == Container::Bundle && !f.has("AndroidManifest.xml") {
        return None;
    }
    let manifest = f
        .get("AndroidManifest.xml")
        .filter(|b| axml::is_axml(b))
        .and_then(|b| axml::decode(&b).ok())
        .map(|(_, m)| m)
        .unwrap_or_default();
    let mut frameworks = Vec::new();
    let lib = |n: &str| f.any(|m| lib_parts(m).is_some_and(|(_, file)| file == n));
    if f.any(|m| m.starts_with("assets/bin/Data/Managed/") && m.ends_with("Assembly-CSharp.dll")) {
        frameworks.push(Framework::UnityMono);
    } else if lib("libil2cpp.so") || f.has("assets/bin/Data/Managed/Metadata/global-metadata.dat") {
        frameworks.push(Framework::UnityIl2Cpp);
    } else if lib("libunity.so") {
        frameworks.push(Framework::UnityMono);
    }
    if lib("libflutter.so") || f.any(|m| m.starts_with("assets/flutter_assets/")) {
        frameworks.push(Framework::Flutter {
            debug: f.has("assets/flutter_assets/kernel_blob.bin"),
        });
    }
    if let Some(b) = f
        .matching(|m| m.starts_with("assets/") && m.ends_with(".bundle") && !m[7..].contains('/'))
        .first()
    {
        let head = f
            .read(b)
            .map(|v| v[..v.len().min(8)].to_vec())
            .unwrap_or_default();
        frameworks.push(Framework::ReactNative {
            hermes: is_hermes(&head),
        });
    } else if lib("libreactnativejni.so") || lib("libreactnative.so") {
        frameworks.push(Framework::ReactNative {
            hermes: lib("libhermes.so"),
        });
    }
    if f.any(|m| m.starts_with("assemblies/") && (m.ends_with(".dll") || m.ends_with(".blob")))
        || f.any(|m| {
            lib_parts(m).is_some_and(|(_, file)| {
                file.starts_with("libassemblies.") || file == "libmonodroid.so"
            })
        })
    {
        frameworks.push(Framework::Xamarin);
    }
    for dir in ["assets/www", "assets/public"] {
        if f.has(&format!("{dir}/index.html")) {
            frameworks.push(Framework::Cordova { dir: dir.into() });
            break;
        }
    }
    if lib("libgodot_android.so") || f.any(|m| m.starts_with("assets/") && m.ends_with(".pck")) {
        frameworks.push(Framework::Godot);
    }
    if f.any(|m| lib_parts(m).is_some_and(|(_, file)| file.starts_with("libcocos"))) {
        frameworks.push(Framework::Cocos);
    }
    if f.any(|m| m == "assets/private.tar" || m == "assets/private.mp3") || lib("libpybundle.so") {
        frameworks.push(Framework::Kivy);
    }
    let mut abis: Vec<String> = Vec::new();
    let mut all_libs: Vec<String> = Vec::new();
    for (n, _, _) in &f.names {
        if let Some((abi, file)) = lib_parts(n) {
            if !abis.iter().any(|a| a == abi) {
                abis.push(abi.to_string());
            }
            if !all_libs.iter().any(|l| l == file) {
                all_libs.push(file.to_string());
            }
        }
    }
    abis.sort();
    all_libs.sort();
    let app_libs = all_libs
        .iter()
        .filter(|l| !is_runtime_lib(l))
        .cloned()
        .collect();
    let dex: Vec<_> =
        f.matching(|m| m.starts_with("classes") && m.ends_with(".dex") && !m.contains('/'));
    let kotlin = f.any(|m| {
        m.starts_with("kotlin/") || (m.starts_with("META-INF/") && m.ends_with(".kotlin_module"))
    }) || dex.iter().take(1).any(|e| {
        f.read(e)
            .is_ok_and(|b| dex_mentions(&b, b"Lkotlin/Metadata;"))
    });
    Some(Scan {
        container: c,
        manifest,
        frameworks,
        kotlin,
        dex_files: dex.len(),
        abis,
        app_libs,
        all_libs,
        apks: ar
            .list
            .iter()
            .map(|(n, _)| n.clone())
            .filter(|n| !n.is_empty())
            .collect(),
    })
}

fn dex_mentions(data: &[u8], needle: &[u8]) -> bool {
    data.windows(needle.len()).any(|w| w == needle)
}

// ------------------------------------------------------------------ tools

#[derive(Debug, Clone, Default)]
pub struct Tools {
    pub java: Option<PathBuf>,
    /// jadx: its launcher (jadx / jadx.bat) or its jadx-*-all.jar.
    pub jadx: Option<PathBuf>,
    /// apktool: apktool.jar or its launcher.
    pub apktool: Option<PathBuf>,
    /// hermes-dec's hbc-decompiler.
    pub hermes: Option<PathBuf>,
}

/// jadx unzips to a folder (bin/jadx, lib/jadx-x.y.z-all.jar): look for that
/// folder in the places rekit looks for tools.
fn find_jadx_folder() -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(me) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
    {
        dirs.push(me.join("tools"));
        dirs.push(me);
    }
    if let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let h = PathBuf::from(h);
        dirs.push(h.join("tools"));
        dirs.push(h.join("Documents").join("rekit").join("tools"));
        dirs.push(h.join("Downloads"));
    }
    for d in dirs {
        let mut found: Vec<PathBuf> = fs::read_dir(&d)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .is_some_and(|n| n.to_string_lossy().to_lowercase().starts_with("jadx"))
            })
            .filter_map(|p| jadx_jar_in(&p))
            .collect();
        found.sort();
        if let Some(j) = found.pop() {
            return Some(j);
        }
    }
    None
}

fn jadx_jar_in(dir: &Path) -> Option<PathBuf> {
    fs::read_dir(dir.join("lib"))
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name().is_some_and(|n| {
                let n = n.to_string_lossy().to_lowercase();
                n.starts_with("jadx-") && n.ends_with("-all.jar")
            })
        })
}

impl Tools {
    pub fn find(jadx: Option<&str>, apktool: Option<&str>, hermes: Option<&str>) -> Tools {
        let java = super::java::Tools::find(None).java;
        let jadx = find_tool(jadx, "REKIT_JADX", &["jadx"], &["jadx-"]).or_else(find_jadx_folder);
        let apktool = find_tool(apktool, "REKIT_APKTOOL", &["apktool"], &["apktool"]);
        let hermes = find_tool(hermes, "REKIT_HERMES_DECOMPILER", &["hbc-decompiler"], &[]);
        Tools {
            java,
            jadx,
            apktool,
            hermes,
        }
    }

    /// A command that runs a Java tool: its jar with our Java, else its launcher.
    fn java_tool(&self, tool: &Path, main_class: Option<&str>) -> Option<Command> {
        // A launcher next to its jar (jadx's bin/ and lib/): run the jar, which
        // avoids .bat quoting on Windows.
        let jar = if is_jar(tool) {
            Some(tool.to_path_buf())
        } else if main_class.is_some() {
            tool.parent().and_then(Path::parent).and_then(jadx_jar_in)
        } else {
            None
        };
        match (jar, &self.java) {
            (Some(jar), Some(java)) => {
                let mut c = Command::new(java);
                match main_class {
                    Some(mc) => c.arg("-cp").arg(jar).arg(mc),
                    None => c.arg("-jar").arg(jar),
                };
                Some(c)
            }
            (Some(_), None) if is_jar(tool) => None,
            _ => Some(Command::new(tool)),
        }
    }

    pub fn jadx_cmd(&self) -> Option<Command> {
        self.java_tool(self.jadx.as_ref()?, Some("jadx.cli.JadxCLI"))
    }
    pub fn apktool_cmd(&self) -> Option<Command> {
        self.java_tool(self.apktool.as_ref()?, None)
    }
}

fn is_jar(p: &Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("jar"))
}

// ------------------------------------------------------------------ .NET assemblies

/// LZ4 block decompression (Xamarin's XALZ-compressed assemblies).
pub fn lz4_block(src: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    let bad = || "damaged LZ4 data".to_string();
    let mut out: Vec<u8> = Vec::with_capacity(expected.min(MAX_ONE));
    let mut i = 0;
    while i < src.len() {
        let token = src[i];
        i += 1;
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let b = *src.get(i).ok_or_else(bad)?;
                i += 1;
                lit += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        let l = src
            .get(i..i.checked_add(lit).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        if out.len() + lit > expected {
            return Err(bad());
        }
        out.extend_from_slice(l);
        i += lit;
        // The last sequence is literals only; a record inside a bigger blob
        // ends when the expected size is reached.
        if i >= src.len() || out.len() == expected {
            break;
        }
        let off = u16::from_le_bytes([
            *src.get(i).ok_or_else(bad)?,
            *src.get(i + 1).ok_or_else(bad)?,
        ]) as usize;
        i += 2;
        if off == 0 || off > out.len() {
            return Err(bad());
        }
        let mut ml = (token & 15) as usize;
        if ml == 15 {
            loop {
                let b = *src.get(i).ok_or_else(bad)?;
                i += 1;
                ml += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        ml += 4;
        if out.len() + ml > expected {
            return Err(bad());
        }
        let start = out.len() - off;
        for k in 0..ml {
            let b = out[start + k];
            out.push(b);
        }
    }
    if out.len() != expected {
        return Err(format!(
            "LZ4 data gave {} bytes, expected {expected}",
            out.len()
        ));
    }
    Ok(out)
}

/// An assembly as stored by Xamarin: plain, or "XALZ" + index + size + LZ4.
pub fn xalz(data: &[u8]) -> Result<Cow<'_, [u8]>, String> {
    if data.starts_with(b"XALZ") && data.len() >= 12 {
        let size = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
        if size > MAX_ONE {
            return Err("compressed assembly too large".into());
        }
        return lz4_block(&data[12..], size).map(Cow::Owned);
    }
    Ok(Cow::Borrowed(data))
}

fn rd16(d: &[u8], o: usize) -> Option<usize> {
    d.get(o..o + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
}
fn rd32(d: &[u8], o: usize) -> Option<usize> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
}

/// Size of a PE image from its headers (end of the last section), if `d` starts with one.
pub fn pe_size(d: &[u8]) -> Option<usize> {
    if !d.starts_with(b"MZ") {
        return None;
    }
    let pe = rd32(d, 0x3c)?;
    if d.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = rd16(d, pe + 6)?;
    let opt = rd16(d, pe + 20)?;
    let sec = pe + 24 + opt;
    let mut end = rd32(d, pe + 24 + 60).unwrap_or(0); // SizeOfHeaders
    for i in 0..nsec.min(96) {
        let s = sec + i * 40;
        let raw_size = rd32(d, s + 16)?;
        let raw_ptr = rd32(d, s + 20)?;
        end = end.max(raw_ptr.checked_add(raw_size)?);
    }
    (end > 0 && end <= MAX_ONE).then_some(end)
}

/// The module name a .NET assembly carries ("App.dll"), read from its metadata.
pub fn dotnet_module_name(d: &[u8]) -> Option<String> {
    let pe = rd32(d, 0x3c)?;
    let opt = pe + 24;
    let magic = rd16(d, opt)?;
    let dirs = opt + if magic == 0x20b { 112 } else { 96 };
    let clr_rva = rd32(d, dirs + 14 * 8)?;
    let nsec = rd16(d, pe + 6)?;
    let sec = opt + rd16(d, pe + 20)?;
    let to_off = |rva: usize| -> Option<usize> {
        (0..nsec.min(96)).find_map(|i| {
            let s = sec + i * 40;
            let va = rd32(d, s + 12)?;
            let vsize = rd32(d, s + 8)?.max(rd32(d, s + 16)?);
            let ptr = rd32(d, s + 20)?;
            (rva >= va && rva < va + vsize).then(|| ptr + rva - va)
        })
    };
    let clr = to_off(clr_rva)?;
    let md = to_off(rd32(d, clr + 8)?)?;
    if rd32(d, md)? != 0x424a_5342 {
        return None;
    }
    let vlen = rd32(d, md + 12)?;
    let mut p = md + 16 + vlen + 2;
    let nstreams = rd16(d, p)?;
    p += 2;
    let (mut tables, mut strings) = (None, None);
    for _ in 0..nstreams.min(16) {
        let off = rd32(d, p)?;
        let name_at = p + 8;
        let name_end = d.get(name_at..)?.iter().position(|&b| b == 0)?;
        let name = d.get(name_at..name_at + name_end)?;
        if name == b"#~" || name == b"#-" {
            tables = Some(md + off);
        } else if name == b"#Strings" {
            strings = Some(md + off);
        }
        p = name_at + ((name_end + 4) & !3);
    }
    let (t, s) = (tables?, strings?);
    let heap = *d.get(t + 6)?;
    let valid = u64::from_le_bytes(d.get(t + 8..t + 16)?.try_into().ok()?);
    if valid & 1 == 0 {
        return None;
    }
    let rows_at = t + 24;
    let first_row = rows_at + 4 * valid.count_ones() as usize;
    // Module: Generation (2), Name (string index).
    let idx = if heap & 1 != 0 {
        rd32(d, first_row + 2)?
    } else {
        rd16(d, first_row + 2)?
    };
    let at = s + idx;
    let end = d.get(at..)?.iter().take(1024).position(|&b| b == 0)?;
    let n = String::from_utf8_lossy(&d[at..at + end]).into_owned();
    (!n.is_empty()).then_some(n)
}

/// Carve .NET assemblies out of an assembly store (assemblies.blob, or the
/// .NET 9 libassemblies.*.blob.so): each is an XALZ record or a plain PE.
pub fn carve_assemblies(blob: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 12 <= blob.len() && out.len() < 4096 {
        let rest = &blob[i..];
        if rest.starts_with(b"XALZ") {
            // The record says how big the assembly is; it is kept whole.
            if let Ok(pe) = xalz(rest) {
                if pe_size(&pe).is_some() {
                    let name = dotnet_module_name(&pe)
                        .unwrap_or_else(|| format!("assembly-{}.dll", out.len()));
                    out.push((name, pe.into_owned()));
                    i += 12;
                    continue;
                }
            }
        } else if rest.starts_with(b"MZ") {
            if let Some(size) = pe_size(rest).filter(|&s| s <= rest.len()) {
                if let Some(name) = dotnet_module_name(&rest[..size]) {
                    out.push((name, rest[..size].to_vec()));
                    i += size;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// Framework assemblies: not the app's code.
pub fn is_framework_assembly(name: &str) -> bool {
    let n = name.trim_end_matches(".dll");
    const PREFIX: &[&str] = &[
        "System",
        "Microsoft.",
        "Mono.",
        "Xamarin.",
        "Java.Interop",
        "mscorlib",
        "netstandard",
        "_Microsoft.Android",
        "Microsoft",
        "SkiaSharp",
        "HarfBuzzSharp",
        "Newtonsoft.",
        "UnityEngine",
        "Unity.",
        "Assembly-CSharp-firstpass",
        "FFImageLoading",
        "CommunityToolkit.",
        "SQLite",
        "SQLitePCL",
        "Plugin.",
        "Polly",
        "Refit",
        "MessagePack",
        "BouncyCastle",
        "Google.",
        "Firebase",
        "Square.",
        "GoogleGson",
        "Jsr305Binding",
        "Kotlin.",
        "AndroidX",
        "Fody",
        "PropertyChanged",
        "Serilog",
        "AutoMapper",
        "DOTween",
        "Mono",
        "Boo.",
        "ICSharpCode.",
        "nunit",
        "Moq",
        "Castle.",
        "Rx",
        "Splat",
        "ReactiveUI",
        "Sentry",
        "Humanizer",
    ];
    n.ends_with(".resources") || PREFIX.iter().any(|p| n.starts_with(p))
}

// ------------------------------------------------------------------ recovery

pub struct Opts {
    pub all: bool,
    pub timeout: Duration,
}

/// What came out, plus the files main.rs decompiles with `rekit export`.
#[derive(Default)]
pub struct Recovered {
    pub outcome: Outcome,
    pub layout: String,
    /// .NET assemblies (Unity Mono, Xamarin) to decompile with ILSpy: (name, path).
    pub dotnet: Vec<(String, PathBuf)>,
    /// Native libraries to decompile: (abi/name, path).
    pub native: Vec<(String, PathBuf)>,
    /// Decompiled classes of bundled libraries (AndroidX, Kotlin...): listed after everything else.
    pub library: Vec<Item>,
}

fn rel(out: &Path, p: &Path) -> String {
    p.strip_prefix(out)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>, depth: u32) {
    if depth > 64 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => walk(&p, out, depth + 1),
            Ok(t) if t.is_file() => out.push(p),
            _ => {}
        }
    }
}

fn last_line(s: &str) -> String {
    s.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("Picked up") && !l.starts_with("INFO"))
        .unwrap_or("")
        .chars()
        .take(300)
        .collect()
}

/// Pick the ABI whose copy of the native code rekit reads best: x86_64, then x86, then ARM.
fn preferred_abi(abis: &[String]) -> Option<String> {
    ["x86_64", "x86", "arm64-v8a", "armeabi-v7a", "armeabi"]
        .iter()
        .find(|a| abis.iter().any(|b| b == *a))
        .map(|s| s.to_string())
        .or_else(|| abis.first().cloned())
}

/// Write `n` (a normalized entry) under `under/`, keeping its path below `strip`.
fn put(
    f: &Files,
    w: &mut Writer,
    e: &(String, usize, String),
    strip: &str,
    under: &str,
) -> Result<String, String> {
    let rest = e.0.strip_prefix(strip).unwrap_or(&e.0);
    let rel = safe_rel(rest).ok_or_else(|| format!("unsafe name {:?}", e.0))?;
    let body = f.read(e)?;
    w.write(&Path::new(under).join(rel), &body)
}

pub fn recover(
    input: &Path,
    data: &[u8],
    scan: &Scan,
    out: &Path,
    tools: &Tools,
    opts: &Opts,
) -> Recovered {
    let mut o = Outcome::default();
    let mut layout = String::new();
    let mut dotnet: Vec<(String, PathBuf)> = Vec::new();
    let mut native: Vec<(String, PathBuf)> = Vec::new();
    let mut library: Vec<Item> = Vec::new();
    let mut w = Writer::new(out);
    let ar = match Archives::open(data, scan.container) {
        Ok(a) => a,
        Err(e) => {
            o.notes.push(e);
            return Recovered {
                outcome: o,
                ..Default::default()
            };
        }
    };
    let f = Files::new(&ar, scan.container);

    // Split bundles: write the APKs out, jadx reads them all together.
    let mut inputs: Vec<PathBuf> = vec![input.to_path_buf()];
    if scan.container == Container::Bundle {
        inputs.clear();
        for (name, bytes) in &ar.list {
            let Some(rp) = safe_rel(name) else { continue };
            if let Ok(p) = w.write(&Path::new("apks").join(rp), bytes) {
                inputs.push(out.join(p));
            }
        }
        layout.push_str("- `apks/`: the split APKs that were inside the bundle (base first).\n");
    }

    // ---- Java/Kotlin: jadx -> Gradle project
    let project = out.join("project");
    let mut jadx_ok = false;
    match tools.jadx_cmd() {
        Some(mut cmd) => {
            cmd.arg("-d")
                .arg(&project)
                .arg("--export-gradle")
                .arg("--show-bad-code")
                .arg("--log-level")
                .arg("error");
            for i in &inputs {
                cmd.arg(i);
            }
            o.tool = Some("jadx".into());
            eprintln!("jadx: decompiling the Java/Kotlin code...");
            match super::run(&mut cmd, opts.timeout, 1 << 20) {
                Ok(ran) => {
                    let mut files = Vec::new();
                    walk(&project, &mut files, 0);
                    // An .aab's manifest is protobuf, which rekit doesn't read: take
                    // the package from the manifest jadx decoded.
                    let pkg = scan
                        .manifest
                        .package
                        .clone()
                        .or_else(|| {
                            let xml = fs::read_to_string(
                                project.join("app/src/main/AndroidManifest.xml"),
                            )
                            .ok()?;
                            let at = xml.find("package=\"")? + 9;
                            let end = xml[at..].find('"')?;
                            Some(xml[at..at + end].to_string()).filter(|p| !p.is_empty())
                        })
                        .unwrap_or_default();
                    let mut items: Vec<Item> = Vec::new();
                    let mut res = 0usize;
                    for p in &files {
                        let ext = p
                            .extension()
                            .map(|e| e.to_string_lossy().to_lowercase())
                            .unwrap_or_default();
                        if ext != "java" && ext != "kt" {
                            res += 1;
                            continue;
                        }
                        let relp = rel(out, p);
                        let class = relp
                            .split_once("/java/")
                            .map(|(_, c)| c)
                            .unwrap_or(&relp)
                            .trim_end_matches(".java")
                            .trim_end_matches(".kt")
                            .replace('/', ".");
                        let text = fs::read_to_string(p).unwrap_or_default();
                        let bad = text.matches("JADX ERROR").count()
                            + text.matches("Code decompiled incorrectly").count()
                            + text.matches("Method dump skipped").count();
                        let warn = text.contains("JADX WARN");
                        items.push(Item {
                            name: class,
                            file: relp,
                            status: if bad > 0 { Status::Partial } else { Status::Ok },
                            note: if bad > 0 {
                                format!("{bad} method(s) jadx couldn't fully decompile (marked JADX ERROR; the bytecode is in a comment)")
                            } else if warn {
                                "jadx left a warning comment (JADX WARN) worth reading".into()
                            } else {
                                String::new()
                            },
                        });
                    }
                    // The app's own classes first, libraries after.
                    items.sort_by_key(|i| {
                        (pkg.is_empty() || !i.name.starts_with(&pkg), i.name.clone())
                    });
                    let own = if pkg.is_empty() {
                        0
                    } else {
                        items.iter().filter(|i| i.name.starts_with(&pkg)).count()
                    };
                    jadx_ok = !items.is_empty();
                    if !jadx_ok {
                        o.items.push(Item {
                            name: "classes.dex".into(),
                            file: String::new(),
                            status: Status::Failed,
                            note: format!("jadx wrote no source: {}", last_line(&ran.stderr)),
                        });
                    } else {
                        if own > 0 {
                            o.notes.push(format!(
                                "{own} of the {} classes are the app's own (package {pkg}); the rest are libraries it bundles (AndroidX, Kotlin, Google...).",
                                items.len()
                            ));
                        }
                        // Libraries go last (main.rs appends them after its own items),
                        // so the report's table starts with the app's code.
                        let (mine, libs): (Vec<Item>, Vec<Item>) = items
                            .into_iter()
                            .partition(|i| !pkg.is_empty() && i.name.starts_with(&pkg));
                        o.items.extend(mine);
                        library = libs;
                        o.extra_files += res;
                    }
                }
                Err(e) => o.notes.push(format!("jadx: {e}")),
            }
            layout.push_str(
                "- `project/`: an Android Studio (Gradle) project made by jadx: `app/src/main/java` holds the Java source, \
                 `app/src/main/res` the decoded resources (layouts, strings, images), `app/src/main/AndroidManifest.xml` the manifest. \
                 Open the folder in Android Studio.\n",
            );
        }
        None => {
            o.next_steps.push(
                "Install jadx (https://github.com/skylot/jadx/releases: unzip jadx-<version>.zip into a `tools` folder next to rekit, \
                 or put its bin folder on PATH) and Java 11 or newer, then recover again: jadx turns the app's bytecode into Java."
                    .into(),
            );
            if tools.jadx.is_some() && tools.java.is_none() {
                o.next_steps.push("jadx was found but Java wasn't: install a JDK or JRE 11+ (e.g. `winget install EclipseAdoptium.Temurin.21.JRE`).".into());
            }
        }
    }

    // ---- Without jadx (or for a .dex): at least the manifest, dex and assets.
    if !jadx_ok {
        if let Some(m) = f.get("AndroidManifest.xml").filter(|b| axml::is_axml(b)) {
            if let Ok((xml, _)) = axml::decode(&m) {
                let _ = w.write(
                    Path::new("project/app/src/main/AndroidManifest.xml"),
                    xml.as_bytes(),
                );
                layout.push_str("- `project/app/src/main/AndroidManifest.xml`: the manifest, decoded by rekit.\n");
            }
        }
        let dex =
            f.matching(|m| m.starts_with("classes") && m.ends_with(".dex") && !m.contains('/'));
        for e in &dex {
            match put(&f, &mut w, e, "", "dex") {
                Ok(file) => o.items.push(Item {
                    name: e.0.clone(),
                    file,
                    status: Status::Extracted,
                    note: "Dalvik bytecode: jadx decompiles it".into(),
                }),
                Err(err) => o.notes.push(err),
            }
        }
        if scan.container == Container::Dex {
            o.items.push(Item {
                name: input
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                file: String::new(),
                status: Status::Extracted,
                note: "no jadx: nothing decompiled".into(),
            });
        }
        if !dex.is_empty() {
            layout.push_str("- `dex/`: the app's Dalvik bytecode (classes*.dex), for jadx.\n");
        }
    }

    // ---- apktool: smali + a project that rebuilds (APKs only).
    let base_apk = match scan.container {
        Container::Apk => Some(input.to_path_buf()),
        Container::Bundle => inputs.first().cloned(),
        _ => None,
    };
    if let (Some(apk), Some(mut cmd)) = (base_apk, tools.apktool_cmd()) {
        let dir = out.join("apktool");
        cmd.arg("d").arg("-f").arg("-o").arg(&dir).arg(&apk);
        eprintln!("apktool: decoding resources and smali...");
        match super::run(&mut cmd, opts.timeout, 1 << 20) {
            Ok(ran) if ran.ok && dir.join("apktool.yml").is_file() => {
                layout.push_str(
                    "- `apktool/`: apktool's decoding: `smali*/` is the exact bytecode as smali, `res/` the resources. \
                     `apktool b apktool` builds an APK from it again (sign it to install).\n",
                );
            }
            Ok(ran) => o
                .notes
                .push(format!("apktool failed: {}", last_line(&ran.stderr))),
            Err(e) => o.notes.push(format!("apktool: {e}")),
        }
    } else if tools.apktool.is_none()
        && matches!(scan.container, Container::Apk | Container::Bundle)
    {
        o.next_steps.push(
            "Optional: apktool (https://apktool.org, apktool.jar next to rekit or in its tools folder) adds smali and a project that rebuilds into an APK."
                .into(),
        );
    }

    // ---- Unity
    for fw in &scan.frameworks {
        match fw {
            Framework::UnityMono => {
                let dlls = f
                    .matching(|m| m.starts_with("assets/bin/Data/Managed/") && m.ends_with(".dll"));
                for e in &dlls {
                    let name = e.0.rsplit('/').next().unwrap_or("").to_string();
                    if let Ok(file) =
                        put(&f, &mut w, e, "assets/bin/Data/Managed/", "unity/Managed")
                    {
                        let game = name.starts_with("Assembly-CSharp")
                            || name.starts_with("Assembly-UnityScript");
                        if game || (opts.all && !is_framework_assembly(&name)) {
                            dotnet
                                .push((name.trim_end_matches(".dll").to_string(), out.join(&file)));
                        }
                    }
                }
                layout.push_str("- `unity/Managed/`: the game's .NET DLLs; each decompiled one is a C# project in `unity/<name>/src/`.\n");
                o.notes.push("Unity scenes, prefabs and assets aren't code; AssetRipper turns assets/bin/Data back into a Unity project.".into());
            }
            Framework::UnityIl2Cpp => {
                let abi = preferred_arm(&scan.abis);
                if let Some(e) = f
                    .matching(|m| {
                        lib_parts(m)
                            .is_some_and(|(a, n)| Some(a) == abi.as_deref() && n == "libil2cpp.so")
                    })
                    .first()
                {
                    let _ = put(&f, &mut w, e, "lib/", "il2cpp");
                }
                if let Some(e) = f
                    .matching(|m| m == "assets/bin/Data/Managed/Metadata/global-metadata.dat")
                    .first()
                {
                    let _ = put(&f, &mut w, e, "assets/bin/Data/Managed/Metadata/", "il2cpp");
                }
                layout.push_str("- `il2cpp/`: libil2cpp.so (the game's code, compiled) and global-metadata.dat (its names).\n");
                o.next_steps.push(
                    "Run Il2CppDumper (https://github.com/Perfare/Il2CppDumper) on il2cpp/<abi>/libil2cpp.so and il2cpp/global-metadata.dat: \
                     it writes dump.cs (every class, method and field, without bodies) and a script that names the functions in Ghidra."
                        .into(),
                );
            }
            Framework::Flutter { .. } => {
                for e in f.matching(|m| lib_parts(m).is_some_and(|(_, n)| n == "libapp.so")) {
                    let _ = put(&f, &mut w, e, "lib/", "flutter");
                }
                for e in f.matching(|m| m == "assets/flutter_assets/kernel_blob.bin") {
                    let _ = put(&f, &mut w, e, "assets/flutter_assets/", "flutter");
                }
                layout.push_str("- `flutter/<abi>/libapp.so`: the app's Dart code, compiled to machine code (the Flutter engine itself is libflutter.so).\n");
                o.next_steps.push(
                    "For the Dart code: blutter (https://github.com/worawit/blutter) on flutter/arm64-v8a/libapp.so recovers class and function names, \
                     object pool strings and annotated ARM64 assembly. The UI assets are in project/app/src/main/assets/flutter_assets."
                        .into(),
                );
            }
            Framework::ReactNative { .. } => {
                for e in f.matching(|m| {
                    m.starts_with("assets/") && m.ends_with(".bundle") && !m[7..].contains('/')
                }) {
                    let Ok(body) = f.read(e) else { continue };
                    let base = e.0.trim_start_matches("assets/").to_string();
                    if is_hermes(&body) {
                        let raw = match w.write(Path::new(&format!("javascript/{base}.hbc")), &body)
                        {
                            Ok(p) => p,
                            Err(err) => {
                                o.notes.push(err);
                                continue;
                            }
                        };
                        let version = u32::from_le_bytes(
                            body.get(8..12)
                                .and_then(|b| b.try_into().ok())
                                .unwrap_or([0; 4]),
                        );
                        match &tools.hermes {
                            Some(hd) => {
                                let js = format!("javascript/{base}.decompiled.js");
                                let mut cmd = Command::new(hd);
                                cmd.arg(out.join(&raw)).arg(out.join(&js));
                                eprintln!("hermes-dec: decompiling {base}...");
                                let ok = super::run(&mut cmd, opts.timeout, 1 << 20);
                                let made = out.join(&js).is_file();
                                o.items.push(Item {
                                    name: base.clone(),
                                    file: if made { js } else { raw },
                                    status: if made { Status::Partial } else { Status::Failed },
                                    note: if made {
                                        format!("Hermes bytecode v{version} decompiled by hermes-dec: real logic and names of properties and strings, but registers instead of variables and gotos instead of loops")
                                    } else {
                                        format!("hermes-dec failed: {}", ok.map(|r| last_line(&r.stderr)).unwrap_or_else(|e| e))
                                    },
                                });
                            }
                            None => {
                                o.items.push(Item {
                                    name: base.clone(),
                                    file: raw,
                                    status: Status::Extracted,
                                    note: format!("Hermes bytecode v{version}: install hermes-dec to decompile it"),
                                });
                                o.next_steps.push(
                                    "Install hermes-dec (`pip install hermes-dec`, which provides hbc-decompiler) and recover again to turn the Hermes bundle into JavaScript."
                                        .into(),
                                );
                            }
                        }
                    } else {
                        match w.write(Path::new(&format!("javascript/{base}.js")), &body) {
                            Ok(file) => o.items.push(Item {
                                name: base.clone(),
                                file,
                                status: Status::Original,
                                note: "the app's JavaScript as Metro bundled it (often minified: a formatter such as Prettier makes it readable)".into(),
                            }),
                            Err(err) => o.notes.push(err),
                        }
                    }
                }
                layout.push_str("- `javascript/`: the React Native JavaScript bundle (and its decompiled form for Hermes bytecode).\n");
            }
            Framework::Xamarin => {
                let mut seen: Vec<String> = Vec::new();
                let mut add = |name: String,
                               bytes: &[u8],
                               w: &mut Writer,
                               dotnet: &mut Vec<(String, PathBuf)>,
                               o: &mut Outcome| {
                    let name = if name.to_lowercase().ends_with(".dll") {
                        name
                    } else {
                        format!("{name}.dll")
                    };
                    if seen.contains(&name) {
                        return;
                    }
                    seen.push(name.clone());
                    let Some(rp) = safe_rel(&name) else { return };
                    if let Ok(file) = w.write(&Path::new("dotnet/assemblies").join(rp), bytes) {
                        if opts.all || !is_framework_assembly(&name) {
                            dotnet
                                .push((name.trim_end_matches(".dll").to_string(), out.join(file)));
                        } else {
                            o.extra_files += 1;
                        }
                    }
                };
                let abi = preferred_arm(&scan.abis);
                // Loose assemblies (older Xamarin): assemblies/Name.dll, maybe XALZ.
                for e in f.matching(|m| m.starts_with("assemblies/") && m.ends_with(".dll")) {
                    let parts: Vec<&str> = e.0.split('/').collect();
                    // assemblies/<abi>/X.dll copies: only the preferred ABI.
                    if parts.len() == 3
                        && Some(parts[1]) != abi.as_deref()
                        && !parts[1].contains('-')
                    {
                        continue;
                    }
                    if let Ok(b) = f.read(e) {
                        match xalz(&b) {
                            Ok(pe) => add(
                                parts.last().unwrap_or(&"x.dll").to_string(),
                                &pe,
                                &mut w,
                                &mut dotnet,
                                &mut o,
                            ),
                            Err(err) => o.notes.push(format!("{}: {err}", e.0)),
                        }
                    }
                }
                // Assembly stores: assemblies/assemblies[.abi].blob (.NET 6-8), lib/<abi>/libassemblies.<abi>.blob.so (.NET 9+).
                let stores = f.matching(|m| {
                    (m.starts_with("assemblies/")
                        && m.ends_with(".blob")
                        && (m == "assemblies/assemblies.blob"
                            || abi
                                .as_deref()
                                .is_some_and(|a| m.contains(&a.replace('-', "_")))))
                        || lib_parts(m).is_some_and(|(a, n)| {
                            n.starts_with("libassemblies.") && Some(a) == abi.as_deref()
                        })
                });
                for e in stores {
                    if let Ok(b) = f.read(e) {
                        for (name, pe) in carve_assemblies(&b) {
                            add(name, &pe, &mut w, &mut dotnet, &mut o);
                        }
                    }
                }
                if seen.is_empty() {
                    o.notes.push("No .NET assemblies could be read out of this Xamarin/MAUI app (its assembly store format may be newer than rekit knows).".into());
                } else {
                    o.notes.push(format!(
                        "{} .NET assemblies pulled out; {} look like the app's own and are decompiled (pass --all to decompile the libraries too).",
                        seen.len(),
                        dotnet.len()
                    ));
                }
                layout.push_str("- `dotnet/assemblies/`: every .NET assembly in the app; `dotnet/<name>/src/` is a C# project for each app assembly.\n");
            }
            Framework::Cordova { dir } => {
                let prefix = format!("{dir}/");
                let mut n = 0;
                for e in f.matching(|m| m.starts_with(&prefix)) {
                    let code = [
                        ".js", ".html", ".htm", ".css", ".json", ".ts", ".mjs", ".map",
                    ]
                    .iter()
                    .any(|x| e.0.to_lowercase().ends_with(x));
                    match put(&f, &mut w, e, &prefix, "web") {
                        Ok(file) if code => o.items.push(Item {
                            name: e.0.clone(),
                            file,
                            status: Status::Original,
                            note: String::new(),
                        }),
                        Ok(_) => n += 1,
                        Err(err) => o.notes.push(err),
                    }
                }
                o.extra_files += n;
                layout.push_str(
                    "- `web/`: the app's web code (HTML, CSS, JavaScript) exactly as packed.\n",
                );
            }
            _ => {}
        }
    }

    // ---- The app's own native libraries.
    if !scan.app_libs.is_empty() {
        let abi = preferred_abi(&scan.abis);
        let can_decompile = abi.as_deref().is_some_and(|a| a.starts_with("x86"));
        let mut taken = 0;
        for name in &scan.app_libs {
            let Some(e) = f
                .matching(|m| {
                    lib_parts(m).is_some_and(|(a, n)| Some(a) == abi.as_deref() && n == name)
                })
                .first()
                .copied()
            else {
                continue;
            };
            match put(&f, &mut w, e, "lib/", "native") {
                Ok(file) => {
                    let size = fs::metadata(out.join(&file)).map(|m| m.len()).unwrap_or(0);
                    // Whole-library decompiles take minutes per MB: big ones only with --all.
                    if can_decompile && (opts.all || (taken < 4 && size <= 4 << 20)) {
                        taken += 1;
                        native.push((
                            file.trim_start_matches("native/").to_string(),
                            out.join(&file),
                        ));
                    } else {
                        o.items.push(Item {
                            name: file.trim_start_matches("native/").to_string(),
                            file,
                            status: Status::Extracted,
                            note: if can_decompile {
                                "not decompiled by default (over 4 MB, or more than 4 libraries; big libraries take a long time): pass --all".into()
                            } else {
                                "ARM code: open it in Ghidra (rekit's built-in decompiler reads x86/x64)".into()
                            },
                        });
                    }
                }
                Err(err) => o.notes.push(err),
            }
        }
        layout.push_str(&format!(
            "- `native/{}/`: the app's own native libraries{}.\n",
            abi.unwrap_or_default(),
            if can_decompile {
                "; `native/<abi>/<lib>-c/` is the C each one decompiles to"
            } else {
                ""
            }
        ));
    }
    // libapp.so (Flutter) and libil2cpp.so (Unity) are pulled out above.
    let runtime: Vec<&String> = scan
        .all_libs
        .iter()
        .filter(|l| is_runtime_lib(l) && *l != "libapp.so" && *l != "libil2cpp.so")
        .collect();
    if !runtime.is_empty() {
        o.notes.push(format!(
            "{} native libraries are engines and runtimes, not the app's code, and were left out: {}{}.",
            runtime.len(),
            runtime.iter().take(10).map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
            if runtime.len() > 10 { ", ..." } else { "" }
        ));
    }
    if scan.dex_files > 0 && jadx_ok {
        o.notes.push(
            "If names look like a, b, c, the app was shrunk with R8/ProGuard: the original names are gone, but the logic is all there. \
             Rename things in Android Studio as you work them out."
                .into(),
        );
    }
    Recovered {
        outcome: o,
        layout,
        dotnet,
        native,
        library,
    }
}

/// ARM64 first for files that only matter on a phone (IL2CPP, Flutter, assembly stores).
fn preferred_arm(abis: &[String]) -> Option<String> {
    ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"]
        .iter()
        .find(|a| abis.iter().any(|b| b == *a))
        .map(|s| s.to_string())
        .or_else(|| abis.first().cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_roundtrip_small() {
        // "abcabcabcabc": 3 literals, then a 9-byte match at offset 3.
        let block = [0x35, b'a', b'b', b'c', 3, 0, 0x00];
        // token 0x35: 3 literals, match length 5+4=9; trailing token with 0 literals ends.
        assert_eq!(lz4_block(&block[..6], 12).unwrap(), b"abcabcabcabc");
        assert!(lz4_block(&[0x35, b'a', b'b', b'c', 9, 0], 12).is_err());
        assert!(lz4_block(&[0xf0], 100).is_err());
    }

    #[test]
    fn runtime_libs() {
        assert!(is_runtime_lib("libflutter.so"));
        assert!(is_runtime_lib("libreact_render_core.so"));
        assert!(is_runtime_lib("libaot-App.dll.so"));
        assert!(!is_runtime_lib("libnative-lib.so"));
        assert!(!is_runtime_lib("libgame.so"));
    }

    #[test]
    fn framework_assemblies() {
        assert!(is_framework_assembly("System.Runtime.dll"));
        assert!(is_framework_assembly("Microsoft.Maui.Controls.dll"));
        assert!(is_framework_assembly(
            "fr/Microsoft.Maui.Controls.resources.dll"
        ));
        assert!(!is_framework_assembly("App.dll"));
        assert!(!is_framework_assembly("Core.dll"));
    }

    #[test]
    fn aab_names() {
        assert_eq!(
            normalize(Container::Aab, "base/dex/classes.dex").as_deref(),
            Some("classes.dex")
        );
        assert_eq!(
            normalize(Container::Aab, "base/lib/x86/a.so").as_deref(),
            Some("lib/x86/a.so")
        );
        assert_eq!(normalize(Container::Aab, "BundleConfig.pb"), None);
    }
}
