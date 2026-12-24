//! iPhone keyboard: no form bar above it.
//!
//! WKWebView puts a bar over the keyboard whenever a text field has focus (up / down
//! arrows to move between fields and a Done check). Harmony has one field on screen at a
//! time, so the bar only takes space from the messages (Alex, 2026-12-24); the keyboard
//! is put away by tapping or dragging the messages instead (`main.rs`, `IOS_HEAD`).
//!
//! WebKit has no switch for the bar. It comes from the `inputAccessoryView` of
//! `WKContentView`, the view inside the web view that takes the keyboard, so this
//! replaces that method with one that returns nil, the way Capacitor's and Cordova's
//! keyboard plugins do.

use std::ffi::CStr;

use objc2::ffi::{class_replaceMethod, objc_getClass, sel_registerName};
use objc2::runtime::{AnyClass, AnyObject, Imp, Sel};

/// `-[WKContentView inputAccessoryView]` replaced: no accessory view.
extern "C-unwind" fn no_accessory_view(_this: *mut AnyObject, _cmd: Sel) -> *mut AnyObject {
    std::ptr::null_mut()
}

/// Hide the form bar for every web view in the process. Call once, before the first
/// web view is made. Does nothing if WebKit's private class is not found.
pub(crate) fn hide_form_accessory_bar() {
    let class: &CStr = c"WKContentView";
    let selector: &CStr = c"inputAccessoryView";
    let types: &CStr = c"@@:";
    // SAFETY: the runtime calls get NUL-terminated C strings that live for the call. The
    // class is checked for null first. The new implementation has the method's exact
    // signature (an object method taking no arguments and returning an object, "@@:"),
    // and returning nil from `inputAccessoryView` is what UIKit does by default.
    #[allow(unsafe_code)]
    unsafe {
        let cls = objc_getClass(class.as_ptr()) as *mut AnyClass;
        if cls.is_null() {
            tracing::warn!("WKContentView not found; the keyboard keeps its form bar");
            return;
        }
        let Some(sel) = sel_registerName(selector.as_ptr()) else {
            return;
        };
        let imp: Imp = std::mem::transmute::<
            extern "C-unwind" fn(*mut AnyObject, Sel) -> *mut AnyObject,
            Imp,
        >(no_accessory_view);
        class_replaceMethod(cls, sel, imp, types.as_ptr());
    }
}
