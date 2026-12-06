import { tagmanager } from "@googleapis/tagmanager";
import { gtmAuth } from "../../lib/google";

export async function getTagManagerClient(_env: unknown) {
  return tagmanager({ version: "v2", auth: gtmAuth() });
}
