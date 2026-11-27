import axios from "axios";

export async function load(url: string) {
  const r = await axios.get(url);
  return r.data;
}
