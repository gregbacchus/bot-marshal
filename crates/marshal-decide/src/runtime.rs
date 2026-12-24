//! Loading ONNX Runtime and choosing the hardware it runs on.
//!
//! ONNX Runtime is loaded from a shared library at startup (`ort`'s `load-dynamic`), not linked
//! at build time. That keeps the build hermetic — nothing is downloaded, no prebuilt C++ binary
//! enters the dependency audit — and lets an operator pick the build that matches their
//! hardware: the CPU build, a CUDA build, Intel's OpenVINO build, Qualcomm's QNN build for an
//! NPU. Which devices exist is therefore a property of the library loaded, and is asked of it.
//!
//! ONNX Runtime allows one environment per process, so this is done once and every model shares
//! the result.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use marshal_config::decision::{DecisionDevice, DecisionRuntime};
use ort::ep::{self, ExecutionProvider};

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("could not load ONNX Runtime from {path}: {reason}")]
    Load { path: String, reason: String },
    #[error(
        "device {device} is not available in the loaded ONNX Runtime (it offers: {available}); \
         load a build of ONNX Runtime with that execution provider, or set device: auto"
    )]
    Unavailable { device: &'static str, available: String },
    #[error("ONNX Runtime: {0}")]
    Ort(String),
    #[error("ONNX Runtime is already loaded with different settings")]
    AlreadyLoaded,
}

/// The loaded runtime: the environment every session is created in, and the device chosen.
#[derive(Debug, Clone)]
pub struct Runtime {
    pub environment: ort::environment::Environment,
    pub device: DecisionDevice,
}

static RUNTIME: OnceLock<(DecisionRuntime, Runtime)> = OnceLock::new();

/// The library path to load: the config's, else `ORT_DYLIB_PATH`, else the platform's file name
/// for the dynamic linker to find.
pub fn library_path(runtime: &DecisionRuntime, base: &Path) -> PathBuf {
    if let Some(lib) = &runtime.library {
        let path = PathBuf::from(lib);
        return if path.is_absolute() { path } else { base.join(path) };
    }
    if let Some(env) = marshal_core::env::var("ORT_DYLIB_PATH").filter(|v| !v.trim().is_empty()) {
        return PathBuf::from(env);
    }
    PathBuf::from(if cfg!(target_os = "windows") {
        "onnxruntime.dll"
    } else if cfg!(target_os = "macos") {
        "libonnxruntime.dylib"
    } else {
        "libonnxruntime.so"
    })
}

/// Load ONNX Runtime and settle the device, once per process. A second call with the same
/// settings returns the first result; with different settings it is refused, because the
/// environment cannot be changed once created.
pub fn load(runtime: &DecisionRuntime, base: &Path) -> Result<Runtime, RuntimeError> {
    if let Some((settings, loaded)) = RUNTIME.get() {
        return if same(settings, runtime) {
            Ok(loaded.clone())
        } else {
            Err(RuntimeError::AlreadyLoaded)
        };
    }
    let path = library_path(runtime, base);
    let builder = ort::init_from(&path).map_err(|e| RuntimeError::Load {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    let available = available_devices();
    let device = choose(runtime.device, &available)?;
    let mut providers = Vec::new();
    if let Some(dispatch) = dispatch(device) {
        // A named device must work or marshal must not start: falling back to the CPU without
        // saying so would hide a misconfiguration behind slower, not wrong, answers. Under
        // `auto` the device was only picked because the library offers it, so a failure to
        // register it is just as much a fault worth stopping for.
        providers.push(dispatch.error_on_failure());
    }
    let mut builder = builder.with_name("bot-marshal").with_execution_providers(providers);
    if let Some(threads) = runtime.threads {
        let options = ort::environment::GlobalThreadPoolOptions::default()
            .with_intra_threads(threads)
            .map_err(|e| RuntimeError::Ort(e.to_string()))?;
        builder = builder.with_global_thread_pool(options);
    }
    let environment = builder.build().map_err(|e| RuntimeError::Ort(e.to_string()))?;
    let loaded = Runtime { environment, device };
    tracing::info!(
        library = %path.display(),
        device = device.as_str(),
        offered = %names(&available),
        "ONNX Runtime loaded"
    );
    let _ = RUNTIME.set((runtime.clone(), loaded.clone()));
    Ok(loaded)
}

fn same(a: &DecisionRuntime, b: &DecisionRuntime) -> bool {
    a.library == b.library && a.device == b.device && a.threads == b.threads
}

/// Accelerators in the order `auto` tries them: the dedicated GPU and NPU paths before the
/// general-purpose OpenVINO one, which also runs on a plain CPU and so says the least about
/// whether there is anything faster to use.
const AUTO_ORDER: [DecisionDevice; 5] = [
    DecisionDevice::Cuda,
    DecisionDevice::Coreml,
    DecisionDevice::Directml,
    DecisionDevice::Qnn,
    DecisionDevice::Openvino,
];

/// The devices the loaded library was built with. CPU is always among them.
pub fn available_devices() -> Vec<DecisionDevice> {
    let mut out = vec![DecisionDevice::Cpu];
    for device in AUTO_ORDER {
        if offered(device) {
            out.push(device);
        }
    }
    out
}

fn offered(device: DecisionDevice) -> bool {
    let result = match device {
        DecisionDevice::Cuda => ep::CUDA::is_available(),
        DecisionDevice::Coreml => ep::CoreML::is_available(),
        DecisionDevice::Directml => ep::DirectML::is_available(),
        DecisionDevice::Qnn => ep::QNN::is_available(),
        DecisionDevice::Openvino => ep::OpenVINO::is_available(),
        DecisionDevice::Cpu | DecisionDevice::Auto => Ok(true),
    };
    result.unwrap_or(false)
}

/// Pick the device for `wanted`, given what the library offers.
pub fn choose(
    wanted: DecisionDevice,
    available: &[DecisionDevice],
) -> Result<DecisionDevice, RuntimeError> {
    match wanted {
        DecisionDevice::Auto => Ok(AUTO_ORDER
            .into_iter()
            .find(|device| available.contains(device))
            .unwrap_or(DecisionDevice::Cpu)),
        device if available.contains(&device) => Ok(device),
        device => {
            Err(RuntimeError::Unavailable { device: device.as_str(), available: names(available) })
        }
    }
}

fn names(devices: &[DecisionDevice]) -> String {
    devices.iter().map(|d| d.as_str()).collect::<Vec<_>>().join(", ")
}

fn dispatch(device: DecisionDevice) -> Option<ep::ExecutionProviderDispatch> {
    match device {
        DecisionDevice::Cuda => Some(ep::CUDA::default().build()),
        DecisionDevice::Coreml => Some(ep::CoreML::default().build()),
        DecisionDevice::Directml => Some(ep::DirectML::default().build()),
        DecisionDevice::Qnn => Some(ep::QNN::default().build()),
        DecisionDevice::Openvino => Some(ep::OpenVINO::default().build()),
        DecisionDevice::Cpu | DecisionDevice::Auto => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DecisionDevice::*;

    #[test]
    fn auto_prefers_an_accelerator_and_falls_back_to_cpu() {
        assert_eq!(choose(Auto, &[Cpu]).unwrap(), Cpu);
        assert_eq!(choose(Auto, &[Cpu, Openvino, Qnn]).unwrap(), Qnn);
        assert_eq!(choose(Auto, &[Cpu, Openvino]).unwrap(), Openvino);
        assert_eq!(choose(Auto, &[Cpu, Cuda, Openvino]).unwrap(), Cuda);
    }

    #[test]
    fn a_named_device_the_library_lacks_is_refused() {
        assert_eq!(choose(Cpu, &[Cpu]).unwrap(), Cpu);
        let err = choose(Qnn, &[Cpu, Cuda]).unwrap_err().to_string();
        assert!(err.contains("qnn") && err.contains("cpu, cuda"), "{err}");
    }

    #[test]
    fn the_library_path_prefers_config_then_environment() {
        let base = Path::new("/etc/marshal");
        let mut rt =
            DecisionRuntime { library: Some("lib/libonnxruntime.so".into()), ..Default::default() };
        assert_eq!(library_path(&rt, base), Path::new("/etc/marshal/lib/libonnxruntime.so"));
        rt.library = Some("/opt/ort/libonnxruntime.so".into());
        assert_eq!(library_path(&rt, base), Path::new("/opt/ort/libonnxruntime.so"));
    }
}
