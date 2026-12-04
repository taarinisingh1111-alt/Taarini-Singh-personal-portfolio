import { initializeApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  onAuthStateChanged,
} from 'firebase/auth';
import firebaseConfig from '../firebase-applet-config.json';

export const SCOPES = [
  'https://www.googleapis.com/auth/gmail.send',
  'https://www.googleapis.com/auth/gmail.readonly',
];

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);

const provider = new GoogleAuthProvider();
for (const scope of SCOPES) {
  provider.addScope(scope);
}
provider.setCustomParameters({
  access_type: 'offline',
  prompt: 'consent',
  login_hint: 'taarinisingh1111@gmail.com',
});

let cachedAccessToken = null;
let isSigningIn = false;

export function initGoogleAuth(onUserChange) {
  return onAuthStateChanged(auth, (user) => {
    if (!user && !isSigningIn) {
      cachedAccessToken = null;
    }
    if (typeof onUserChange === 'function') {
      onUserChange(user, cachedAccessToken);
    }
  });
}

export async function signInWithGoogleForGmail() {
  isSigningIn = true;
  try {
    const result = await signInWithPopup(auth, provider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Google sign-in did not return an access token.');
    }

    cachedAccessToken = credential.accessToken;
    const tokenResponse = result?._tokenResponse || {};
    const expiresInSec = Number(tokenResponse.expiresIn || 3600);
    const expiresAt = new Date(Date.now() + expiresInSec * 1000).toISOString();

    return {
      email: result.user?.email || '',
      accessToken: cachedAccessToken,
      refreshToken: tokenResponse.oauthRefreshToken || null,
      accessType: 'offline',
      scope: SCOPES.join(' '),
      tokenType: 'Bearer',
      expiresAt,
    };
  } finally {
    isSigningIn = false;
  }
}

export async function signOutGoogle() {
  cachedAccessToken = null;
  await signOut(auth);
}
