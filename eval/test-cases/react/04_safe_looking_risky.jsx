import React from "react";
import DOMPurify from "dompurify";

// Test case: intentionally contains patterns that LOOK risky but are handled safely.
function ArticleBody({ htmlContent }) {
  // Safe: content is sanitized through DOMPurify before being rendered,
  // even though dangerouslySetInnerHTML appears here.
  const clean = DOMPurify.sanitize(htmlContent);
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}

function ExternalLink({ url, label }) {
  // Safe: url is validated against an allowlist of known-safe protocols
  // before this component ever receives it as a prop (validated upstream).
  const isHttp = url.startsWith("https://") || url.startsWith("http://");
  if (!isHttp) return null;
  return (
    <a href={url} target="_blank" rel="noopener noreferrer">
      {label}
    </a>
  );
}

export { ArticleBody, ExternalLink };
