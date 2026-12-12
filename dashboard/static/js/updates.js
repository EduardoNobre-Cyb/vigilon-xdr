function loadUpdates() {
  const list = document.getElementById('updates-list');
  authFetch('/api/updates')
    .then(res => res.json())
    .then(releases => {
      list.replaceChildren();
      releases.forEach(release => {
        const card = document.createElement('div');
        card.className = 'dashboard-card dashboard-card-full';

        const title = document.createElement('h3');
        // Sensor releases have a version; dashboard-only updates have a title instead.
        title.textContent = release.title || `Version ${release.version}`;

        const date = document.createElement('div');
        date.className = 'update-date';
        date.textContent = release.date;

        const notes = document.createElement('ul');
        notes.className = 'update-notes';
        release.notes.forEach(line => {
          const item = document.createElement('li');
          item.textContent = line;
          notes.appendChild(item);
        });

        card.append(title, date, notes);
        list.appendChild(card);
      });
    })
    .catch(() => {
      list.textContent = "Couldn't load the updates. Try again later.";
    });
}