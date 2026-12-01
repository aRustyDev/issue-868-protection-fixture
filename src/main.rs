/// Returns a friendly message for the named person.
fn greeting(name: &str) -> String { format!("Hello, {name}!") }
fn main() { println!("{}", greeting("fixture")); }
#[cfg(test)] mod tests {
    use super::greeting;
    #[test] fn greets_by_name() { assert_eq!(greeting("world"), "Hello, world!"); }
}
