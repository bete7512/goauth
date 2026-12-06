const token =
  /("(?:\\.|[^"\\])*"|\b(?:package|import|func|if|for|range|defer|return|nil)\b|\b(?:New|Use|Initialize|Close|Fatal|NewGormStorage|RequireAuth|Register|Handle|ListenAndServe)\b)/g;
const keyword = /^(package|import|func|if|for|range|defer|return|nil)$/;
const call =
  /^(New|Use|Initialize|Close|Fatal|NewGormStorage|RequireAuth|Register|Handle|ListenAndServe)$/;

function tokenClass(part: string) {
  if (part.startsWith('"')) return "syntax-string";
  if (keyword.test(part)) return "syntax-keyword";
  if (call.test(part)) return "syntax-function";
  return undefined;
}

/** Go source with line numbers and light highlighting, for a `pre` element. */
export function CodeLines({ code }: { code: string }) {
  return (
    <code>
      {code.split("\n").map((line, index) => {
        const comment = line.indexOf("//");
        const source = comment === -1 ? line : line.slice(0, comment);
        return (
          <span className="code-line" key={index}>
            <span className="line-number" aria-hidden>
              {index + 1}
            </span>
            {source.split(token).map((part, i) => (
              <span key={i} className={tokenClass(part)}>
                {part}
              </span>
            ))}
            {comment !== -1 && (
              <span className="syntax-comment">{line.slice(comment)}</span>
            )}
            {"\n"}
          </span>
        );
      })}
    </code>
  );
}
