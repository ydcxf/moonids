# MoonIDS

MoonBit library for parsing Suricata rules and inspecting decoded packets offline.

```mbt check
///|
test "protocol label" {
  let protocol : @moonids.Protocol = Tcp
  assert_eq(protocol.name(), "TCP")
}
```
