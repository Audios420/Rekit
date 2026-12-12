//! rekit-decomp: rekit's built-in decompiler engine. The work is done in C++
//! (Ghidra's decompiler plus ../rekit_decomp.cc); this just hands over the
//! command line. rekit runs it; see `rekit decompile --with builtin`.
//!
//!   rekit-decomp <specs-root> <request-file>

use std::ffi::CString;
use std::os::raw::{c_char, c_int};

extern "C" {
    fn rekit_decomp_main(argc: c_int, argv: *mut *mut c_char) -> c_int;
}

fn main() {
    let args: Vec<CString> = std::env::args_os()
        .map(|a| CString::new(a.to_string_lossy().into_owned()).unwrap_or_default())
        .collect();
    let mut ptrs: Vec<*mut c_char> = args.iter().map(|a| a.as_ptr() as *mut c_char).collect();
    ptrs.push(std::ptr::null_mut());
    let code = unsafe { rekit_decomp_main(args.len() as c_int, ptrs.as_mut_ptr()) };
    std::process::exit(code);
}
