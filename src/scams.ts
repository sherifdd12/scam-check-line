// Domain model for Scam Check Line: verdicts, scam types, red-flag checklist,
// and tailored elder-friendly safety guidance. Pure data, zero side effects.

export type Verdict = "likely_scam" | "suspicious" | "probably_fine";

export type ScamType =
  | "government_impersonation"
  | "tech_support"
  | "grandparent_emergency"
  | "bank_fraud"
  | "romance"
  | "prize_lottery"
  | "delivery_fee"
  | "job_offer"
  | "investment_crypto"
  | "none"
  | "unknown";

export type RedFlagId =
  | "unusual_payment"
  | "money_requested"
  | "secrecy"
  | "urgency"
  | "remote_access"
  | "otp_or_credentials"
  | "unsolicited_contact"
  | "suspicious_link";

export type SafeSignalId =
  | "self_initiated"
  | "expected_contact"
  | "verified_official";

export const SAFETY_DISCLAIMER =
  "This is general safety guidance, not legal or financial advice. For official help, call the number on the back of your card, report scams at reportfraud.ftc.gov, or call local police for threats.";

export const SPOKEN_DISCLAIMER =
  "Please remember, this is safety guidance, not legal or financial advice.";

export const VERDICT_LABELS: Record<Verdict, string> = {
  likely_scam: "Likely scam",
  suspicious: "Suspicious",
  probably_fine: "Probably fine",
};

export interface ScamTypeInfo {
  id: ScamType;
  label: string;
  shortLabel: string;
  radarTrackable: boolean;
  /** Default prioritized follow-up questions tailored to this scam type. */
  priorityQuestions: RedFlagId[];
  /** Concrete next steps when verdict is likely_scam or suspicious. */
  nextSteps: string[];
  /** Default anonymized one-line summary template when no custom details are needed. */
  summaryTemplate: string;
}

export const SCAM_TYPES: Record<ScamType, ScamTypeInfo> = {
  government_impersonation: {
    id: "government_impersonation",
    label: "Government impersonation scam",
    shortLabel: "Government impersonation",
    radarTrackable: true,
    priorityQuestions: ["unusual_payment", "urgency", "secrecy", "otp_or_credentials"],
    nextSteps: [
      "Hang up right away and block the number. Real government agencies like the IRS, Social Security, or police never demand gift cards, wire transfers, or crypto over the phone.",
      "If you want to double-check, contact the agency directly through its official website or a number on an official paper notice — never a number the caller gave you.",
      "Tell a trusted family member, and report the call to the FTC at reportfraud.ftc.gov. Call local police if anyone made threats.",
    ],
    summaryTemplate: "Caller reported an impersonator claiming to be a government agency pressuring urgent payment.",
  },
  tech_support: {
    id: "tech_support",
    label: "Tech support scam",
    shortLabel: "Tech support",
    radarTrackable: true,
    priorityQuestions: ["remote_access", "unusual_payment", "urgency", "otp_or_credentials"],
    nextSteps: [
      "Hang up and close the browser window or restart your computer. Real tech companies like Microsoft or Apple do not call out of the blue about viruses.",
      "Never install remote-access software or let a stranger control your screen. If you already installed one, disconnect from Wi-Fi and ask a trusted family member or local shop to remove it.",
      "If you shared any banking details, call your bank using the number printed on the back of your card, and report this at reportfraud.ftc.gov.",
    ],
    summaryTemplate: "Caller reported a fake tech support alert asking for remote computer access or payment.",
  },
  grandparent_emergency: {
    id: "grandparent_emergency",
    label: "Grandparent or family emergency scam",
    shortLabel: "Grandparent emergency",
    radarTrackable: true,
    priorityQuestions: ["secrecy", "unusual_payment", "urgency", "money_requested"],
    nextSteps: [
      "Hang up and call your family member directly on the phone number you already know, or call another relative to verify they are safe.",
      "Never send cash, gift cards, wire transfers, or bail money to someone who tells you to keep it a secret from the rest of the family.",
      "Let another family member know right away, and report the call at reportfraud.ftc.gov or to local police.",
    ],
    summaryTemplate: "Caller reported an urgent family emergency plea requesting secrecy and immediate money.",
  },
  bank_fraud: {
    id: "bank_fraud",
    label: "Bank or account fraud scam",
    shortLabel: "Bank fraud",
    radarTrackable: true,
    priorityQuestions: ["otp_or_credentials", "urgency", "unusual_payment", "secrecy"],
    nextSteps: [
      "Hang up and do not read back any one-time codes, PINs, or card numbers. Your real bank will never ask you to move money to a 'safe account' or buy gift cards.",
      "Call your bank yourself using only the official phone number printed on the back of your debit or credit card.",
      "Tell a trusted family member what happened, and report the attempt to the FTC at reportfraud.ftc.gov.",
    ],
    summaryTemplate: "Caller reported someone posing as a bank fraud department asking for codes or account transfers.",
  },
  romance: {
    id: "romance",
    label: "Romance scam",
    shortLabel: "Romance",
    radarTrackable: true,
    priorityQuestions: ["unusual_payment", "secrecy", "money_requested", "urgency"],
    nextSteps: [
      "Stop sending money, gift cards, or crypto, and pause before sending anything else. Scammers often build trust online and invent sudden travel, customs, or medical emergencies.",
      "Talk it through with a trusted family member or close friend who can look at the messages with fresh eyes.",
      "If you sent money through your bank or card, call the number on the back of your card right away, and report it at reportfraud.ftc.gov.",
    ],
    summaryTemplate: "Caller reported an online romantic contact requesting money or gift cards for a sudden emergency.",
  },
  prize_lottery: {
    id: "prize_lottery",
    label: "Prize or lottery scam",
    shortLabel: "Prize / lottery",
    radarTrackable: true,
    priorityQuestions: ["money_requested", "unusual_payment", "urgency", "secrecy"],
    nextSteps: [
      "Hang up and do not pay any taxes, shipping, or processing fees. Real sweepstakes and lotteries never require you to pay upfront or send gift cards to claim a prize.",
      "Do not share your bank account or Social Security number to 'receive winnings.'",
      "Tell a trusted family member, and report the contact at reportfraud.ftc.gov.",
    ],
    summaryTemplate: "Caller reported a prize or lottery notification demanding upfront fees or gift cards.",
  },
  delivery_fee: {
    id: "delivery_fee",
    label: "Delivery fee scam",
    shortLabel: "Delivery fee",
    radarTrackable: true,
    priorityQuestions: ["suspicious_link", "money_requested", "otp_or_credentials", "urgency"],
    nextSteps: [
      "Do not tap the link or enter card details. Delete the text and block the sender.",
      "If you are expecting a package, check the tracking number directly on the carrier's official website or app by typing the address yourself.",
      "If you already typed in a card number, call the number on the back of your card right away, and report the message at reportfraud.ftc.gov.",
    ],
    summaryTemplate: "Caller reported an unexpected package delivery message asking for a fee or link click.",
  },
  job_offer: {
    id: "job_offer",
    label: "Job offer scam",
    shortLabel: "Job offer",
    radarTrackable: true,
    priorityQuestions: ["money_requested", "unusual_payment", "otp_or_credentials", "urgency"],
    nextSteps: [
      "Do not deposit a check from a stranger and send part of it back, and never pay upfront fees or crypto to unlock a job or 'equipment.'",
      "Verify any job opening directly on the company's official careers page using a number you find yourself.",
      "If you already deposited a check or shared bank info, call your bank using the number on the back of your card, and report it at reportfraud.ftc.gov.",
    ],
    summaryTemplate: "Caller reported an unsolicited job offer involving upfront payments, crypto tasks, or a suspicious check.",
  },
  investment_crypto: {
    id: "investment_crypto",
    label: "Investment or crypto scam",
    shortLabel: "Investment / crypto",
    radarTrackable: true,
    priorityQuestions: ["unusual_payment", "secrecy", "urgency", "remote_access"],
    nextSteps: [
      "Stop sending money or cryptocurrency right away, and do not pay any 'tax' or 'unlock fee' to withdraw profits — those fees are part of the scam.",
      "No legitimate investment guarantees high, fast, risk-free returns. Talk with a trusted family member or a licensed advisor you find independently.",
      "Call your bank using the number on the back of your card if funds were transferred, and report the scam at reportfraud.ftc.gov.",
    ],
    summaryTemplate: "Caller reported an investment or cryptocurrency pitch promising high returns or demanding transfers.",
  },
  unknown: {
    id: "unknown",
    label: "Suspicious contact",
    shortLabel: "Other suspicious",
    radarTrackable: true,
    priorityQuestions: ["unusual_payment", "urgency", "secrecy", "otp_or_credentials", "remote_access"],
    nextSteps: [
      "Pause and do not send money, share codes, or click links until you verify who contacted you.",
      "Look up the organization yourself using the number on the back of your card or an official statement — never use a number or link from the suspicious message.",
      "Talk it over with a trusted family member, and report anything fraudulent at reportfraud.ftc.gov.",
    ],
    summaryTemplate: "Caller reported a suspicious call or message showing warning signs of fraud.",
  },
  none: {
    id: "none",
    label: "No scam signs found",
    shortLabel: "Probably fine",
    radarTrackable: false,
    priorityQuestions: ["money_requested", "otp_or_credentials", "urgency", "remote_access"],
    nextSteps: [
      "This does not show the usual scam warning signs, so it is probably fine.",
      "Still, never share passwords, card numbers, or one-time codes on an incoming call, and if anything changes or feels pushy later, hang up.",
      "When in doubt, you can always call the official number printed on your card, bill, or appointment card to be one hundred percent sure.",
    ],
    summaryTemplate: "Caller checked a routine contact with no scam warning signs detected.",
  },
};

export const RADAR_SCAM_TYPES: ScamType[] = [
  "government_impersonation",
  "tech_support",
  "grandparent_emergency",
  "bank_fraud",
  "romance",
  "prize_lottery",
  "delivery_fee",
  "job_offer",
  "investment_crypto",
];

export interface RedFlagInfo {
  id: RedFlagId;
  label: string;
  weight: number;
  /** Natural, short spoken question for the advisor to ask if this flag is still unknown. */
  question: string;
}

export const RED_FLAGS: Record<RedFlagId, RedFlagInfo> = {
  unusual_payment: {
    id: "unusual_payment",
    label: "Gift cards, wire, or crypto",
    weight: 3,
    question: "Did they ask you to pay with gift cards, a wire transfer, cryptocurrency, or cash?",
  },
  remote_access: {
    id: "remote_access",
    label: "Remote device access",
    weight: 3,
    question: "Did they ask to connect to your computer or phone, or have you install any software?",
  },
  otp_or_credentials: {
    id: "otp_or_credentials",
    label: "Asked for codes or logins",
    weight: 3,
    question: "Did they ask for a verification code sent to your phone, a password, or your card or bank details?",
  },
  secrecy: {
    id: "secrecy",
    label: "Asked for secrecy",
    weight: 2,
    question: "Did they ask you to keep this a secret, not tell your family, or stay on the phone while you pay?",
  },
  urgency: {
    id: "urgency",
    label: "Urgent pressure or threats",
    weight: 2,
    question: "Are they pressuring you to act right away today, or threatening arrest or closing an account?",
  },
  money_requested: {
    id: "money_requested",
    label: "Asked for money or fees",
    weight: 1,
    question: "Did they ask you to pay money, a fee, or deposit a check?",
  },
  suspicious_link: {
    id: "suspicious_link",
    label: "Unexpected link or callback",
    weight: 1,
    question: "Did they tell you to click a link in a text or call back a phone number they gave you?",
  },
  unsolicited_contact: {
    id: "unsolicited_contact",
    label: "Unsolicited contact",
    weight: 1,
    question: "Did they contact you out of the blue, or were you already expecting to hear from them?",
  },
};
