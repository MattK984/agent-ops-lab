import { Shell } from "@/components/shell";

export default function NotFound() {
  return (
    <Shell>
      <h1>Not found</h1>
      <p>
        There is nothing at this address. Go to the <a href="/">overview</a> or the <a href="/assets">assets</a>.
      </p>
    </Shell>
  );
}
