//! On Linux the client keeps its memory out of core dumps: once
//! `keep_memory_private` returned, no core file can be written and the
//! process is not dumpable, which a core pattern that pipes to a handler
//! obeys too. A test binary of its own, since it changes its process.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};

#[test]
fn no_core_file_and_no_dump_once_the_memory_is_kept_private() {
    monolith_desktop::keep_memory_private().unwrap();
    let limit = getrlimit(Resource::Core);
    assert_eq!(limit.current, Some(0));
    assert_eq!(limit.maximum, Some(0));
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
}
