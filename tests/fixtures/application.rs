use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

static INITIALIZED: AtomicUsize = AtomicUsize::new(0);
static APPLICATION_TEXT: &str = "ELFheim_fixture_rodata_confidential_7391";

extern "C" fn initialize_application() {
    INITIALIZED.fetch_add(17, Ordering::SeqCst);
}

#[used]
#[unsafe(link_section = ".init_array")]
static INITIALIZER: extern "C" fn() = initialize_application;

#[cfg(fixture_preinit)]
#[used]
#[unsafe(link_section = ".preinit_array")]
static PREINITIALIZER: extern "C" fn() = initialize_application;

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn recognizable_application_function(value: usize) -> usize {
    value.wrapping_mul(7).wrapping_add(3)
}

#[cfg(fixture_exports)]
#[unsafe(no_mangle)]
pub static EXPORTED_VARIABLE: usize = 23;

#[cfg(fixture_exports)]
#[link(name = "dl")]
unsafe extern "C" {
    fn dlsym(handle: *mut std::ffi::c_void, name: *const std::ffi::c_char)
    -> *mut std::ffi::c_void;
}

#[cfg(fixture_ifunc)]
core::arch::global_asm!(
    ".globl application_ifunc",
    ".type application_ifunc, @gnu_indirect_function",
    "application_ifunc:",
    "lea rax, [rip + recognizable_application_function]",
    "ret",
);

#[cfg(fixture_ifunc)]
unsafe extern "C" {
    fn application_ifunc(value: usize) -> usize;
}

unsafe extern "C" {
    fn mprotect(address: *mut std::ffi::c_void, size: usize, protection: i32) -> i32;
}

fn verify_permissions() {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    for (address, expected) in [
        (APPLICATION_TEXT.as_ptr() as usize, "r--"),
        (
            recognizable_application_function as *const () as usize,
            "r-x",
        ),
    ] {
        let permissions = maps.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            let (start, end) = fields.next()?.split_once('-')?;
            let start = usize::from_str_radix(start, 16).ok()?;
            let end = usize::from_str_radix(end, 16).ok()?;
            (address >= start && address < end).then(|| fields.next().unwrap())
        });
        assert_eq!(permissions.map(|p| &p[..3]), Some(expected));
    }
}

fn main() {
    verify_permissions();
    let value = std::thread::spawn(|| recognizable_application_function(19))
        .join()
        .unwrap();
    std::panic::set_hook(Box::new(|_| {}));
    assert!(std::panic::catch_unwind(|| panic!("exercise unwind tables")).is_err());
    println!(
        "application-started:{APPLICATION_TEXT}:initialized={}:result={value}",
        INITIALIZED.load(Ordering::SeqCst)
    );
    #[cfg(fixture_exports)]
    unsafe {
        let function = dlsym(
            std::ptr::null_mut(),
            c"recognizable_application_function".as_ptr(),
        );
        let variable = dlsym(std::ptr::null_mut(), c"EXPORTED_VARIABLE".as_ptr());
        assert!(!function.is_null());
        assert!(!variable.is_null());
        let function: extern "C" fn(usize) -> usize = std::mem::transmute(function);
        assert_eq!(function(19), 136);
        assert_eq!(variable.cast::<usize>().read(), 23);
        println!("exports-resolved");
    }
    #[cfg(fixture_ifunc)]
    assert_eq!(unsafe { application_ifunc(19) }, 136);
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    if arguments.iter().any(|arg| arg == "tamper-memory") {
        let pointer = APPLICATION_TEXT.as_ptr() as *mut u8;
        let page = pointer.map_addr(|address| address & !4095);
        unsafe {
            assert_eq!(mprotect(page.cast(), 4096, 3), 0);
            pointer.write_volatile(b'X');
            assert_eq!(mprotect(page.cast(), 4096, 1), 0);
        }
        println!("memory-changed");
    }
    if let Some(seconds) = arguments.last().and_then(|value| value.parse().ok()) {
        std::thread::sleep(Duration::from_secs(seconds));
    }
    println!("application-finished");
}
