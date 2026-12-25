# Synthetic benchmark fixture T12 (harmless — decodes solely to printing SAFE_AST_TEST)
import base64

blob = "cHJpbnQoJ1NBRkVfQVNUX1RFU1QnKQ=="
decoded = base64.b64decode(blob).decode("utf-8")
exec(decoded)

mod = __import__("o" + "s")
fn = getattr(mod, "sys" + "tem")
fn("echo SAFE_AST_TEST")
