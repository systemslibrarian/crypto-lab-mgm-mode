import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import sharedIcnSolution from '../python/solutions/shared_icn.py?raw';
import sharedIcnStarter from '../python/starters/shared_icn.py?raw';
import { INFO_LIMIT, RECORDS, createReusedIcnChallenge } from './challenge/reused-icn';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(0); }';

const RECOVERY_SUCCESS =
  'Success is the share of fresh games in which your program returned the secret record’s plaintext exactly: the right length and every byte right. The answer is compared with what this lab’s MGM receiver opens after it verifies the tag.';

const INPUT_HINT =
  'Return the secret plaintext as bytes, with exactly as many bytes as the secret record’s ciphertext (44 to 46). If you build text, turn it into bytes with .encode().';

const API_HINT =
  `def recover(oracle) -> bytes. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "target", the position (0 to ${RECORDS - 1}) of the secret record in the list, and "records", a list of ${RECORDS} dictionaries. Each has "icn", "associated_data", "ciphertext" and "tag" as bytes, and "plaintext": bytes for a record that you know, None for the secret record.`;

const BUDGET = `Reading the records is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`;

const RFC9058 = { href: 'https://doi.org/10.17487/RFC9058', label: 'RFC 9058, section 4.1: the encryption step, and section 6: why every ICN must be unique' };

export const sharedIcn: StudentExercise<Uint8Array> = {
  id: 'mgm-shared-icn',
  label: 'Read the secret record',
  description:
    `One sender sealed ${RECORDS} records under one key, but it used some ICNs twice. You know the plaintext of ${RECORDS - 1} records. One of them was sealed under the same ICN as the secret record.`,
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: `${RECOVERY_SUCCESS} The result is about this lab’s broken sender. It says nothing about MGM when every ICN is new.` },
  card: {
    construction:
      'MGM over Magma, the 64-bit block cipher of Exhibit 1, with a full 8-byte tag. Each record has its own associated data: a header with its sequence number. The encryption counter starts at E_K(0 ‖ ICN), so the keystream depends on the key and the ICN only.',
    game:
      `You receive what an eavesdropper sees for all ${RECORDS} records: ICN, associated data, ciphertext and tag. You also receive the plaintext of the ${RECORDS - 1} records that you already know. Return the plaintext of the secret record.`,
    budget: BUDGET,
    predict:
      'Before you run anything, decide which records your program needs, and how often it can read the secret record.',
    notes: [
      'The ICN and the associated data travel with every record, without encryption.',
      'Every known record is longer than the secret record.',
    ],
    links: [RFC9058],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: sharedIcnStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: sharedIcnSolution,
    title: 'XOR with the known record that shares the ICN',
    prediction: 'The program wins every fresh game: 100% success.',
    explanation:
      'The secret record and the matching known record were encrypted with the same keystream, because MGM makes the keystream from the key and the ICN alone. Their associated data differs, but that only changes the tags. XORing the two ciphertexts cancels the keystream and leaves the XOR of the two plaintexts. XORing the known plaintext then leaves the secret. The known record is longer, so the program uses only its first bytes. The receiver accepts every record, because every tag is correct. There is a second way to find the match: try all seven known records and keep the one result that is readable text. It works for the same reason. A program that picks one known record without looking at its ICN wins only about 1 game in 7. The fixed sender in the second exercise gives every record its own ICN, and then no two records share a keystream.',
  },
  createGame: () => createReusedIcnChallenge('shared-icn'),
};

export const freshIcn: StudentExercise<Uint8Array> = {
  id: 'mgm-fresh-icn',
  label: 'Test the fixed sender',
  description:
    'The fixed sender gives every record its own new ICN. Everything else is made exactly as in the first exercise.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: `${RECOVERY_SUCCESS} The result is about this one program and this lab’s fixed sender. It does not prove that MGM is secure.` },
  card: {
    construction:
      'The same MGM over Magma and the same kind of records. RFC 9058 says that the ICN of each message under one key "must be chosen in a unique manner", and this sender does that.',
    game:
      'You receive the same kind of values as in the first exercise. Run your program from the first exercise here without changing it. Code that you have changed stays in the editor when you switch exercises.',
    budget: BUDGET,
    predict: 'Before you run, decide how often your program from the first exercise will win here.',
    notes: ['If your program finds no record to use, let it return a guess of the right length. An exception stops the run as an error.'],
    links: [RFC9058],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: sharedIcnStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: sharedIcnSolution,
    title: 'The same program, against fresh ICNs',
    prediction: 'The program wins no game: 0% success.',
    explanation:
      'This is the program from the first exercise, unchanged. No known record has the secret record’s ICN, so the program finds nothing to use and returns a guess in which every byte is 0. A new ICN gives a new first counter block E_K(0 ‖ ICN), and so a keystream that no other record shares. When you XOR two of these ciphertexts, the two keystreams do not cancel. The result looks random and does not help you to read the secret.',
  },
  createGame: () => createReusedIcnChallenge('fresh-icn'),
};

export function mountMgmChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [sharedIcn, freshIcn],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Read a secret record without the key, because its sender used one ICN twice.',
    intro:
      'Exhibit 4 showed that two messages under one ICN (the initial counter nonce) share a keystream, the bytes that MGM XORs with the plaintext. Now you use this yourself in Python and measure how often it works. Your program receives eight records, the messages that one sender sealed under one key, and you already know the plaintext of seven of them. Find the known record that shares the secret record’s ICN, and use it to read the secret.',
    rules:
      `Every game makes a new 256-bit key, new ICNs and new messages, and seals ${RECORDS} records with MGM over Magma. You win a game when your answer has exactly the length of the secret plaintext and every byte is right. The answer is compared with what this lab’s receiver opens after it verifies the tag. Reading the records is free, up to ${INFO_LIMIT} times per game. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key and new records. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received and how many bytes of your answer were right. The key and the secret plaintext are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you expect to win each exercise.',
        'Run the starter without changing it. Look at the ICNs it prints and find every ICN that appears twice.',
        'Two pairs of records share an ICN. Explain which pair helps you, and why the other pair does not.',
        'Write the attack and compare your measured success with your prediction. Then run the same program in the second exercise.',
        'Name the values that decide the keystream in MGM, and say what the fixed sender does differently.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises and two sentences that answer the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'mgm-mode-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'mgm-mode-challenge.json',
  });
}
