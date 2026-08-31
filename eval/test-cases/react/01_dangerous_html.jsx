import React from "react";

// Test case: a blog post component that renders a user-submitted bio.
function UserProfile({ user }) {
  return (
    <div className="profile">
      <h2>{user.name}</h2>
      {/* VULNERABLE: user.bio comes straight from profile edit form, unsanitized */}
      <div dangerouslySetInnerHTML={{ __html: user.bio }} />
    </div>
  );
}

export default UserProfile;
