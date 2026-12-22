import './style.css';
import { mountWorkbench } from './ui/workbench';
import { mountLimits, mountReuse, mountRfcCheck, mountSbox } from './ui/exhibits';
import { mountMgmChallenge } from './student-challenge';

mountWorkbench();
mountRfcCheck();
mountReuse();
mountLimits();
mountSbox();

// The exhibits above are drawn synchronously, so the page has its final height when the panel mounts.
const challenge = document.getElementById('challenge');
if (challenge) {
  mountMgmChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);
}
