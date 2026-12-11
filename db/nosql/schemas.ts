/**
 * MongoDB $jsonSchema validator for the `users` collection.
 *
 * IMPORTANT for the report: $jsonSchema is enforced on WRITES (insert/update) only.
 * It protects data integrity but does NOT inspect the filter of a find() query,
 * so on its own it cannot stop operator injection in a login query.
 */
export const USERNAME_PATTERN = '^[a-zA-Z0-9_.-]{3,32}$';
export const PASSWORD_HASH_PATTERN = '^[a-f0-9]{64}$'; // hex SHA-256 / HMAC-SHA256
export const ROLES = ['user', 'editor', 'admin'] as const;

export const usersJsonSchema = {
  bsonType: 'object',
  title: 'users',
  required: ['username', 'passwordHash', 'role'],
  additionalProperties: false,
  properties: {
    _id: { bsonType: 'objectId' }, // must be listed because additionalProperties is false
    username: {
      bsonType: 'string',
      pattern: USERNAME_PATTERN,
      description: '3-32 chars: letters, digits, underscore, dot, hyphen',
    },
    passwordHash: {
      bsonType: 'string',
      pattern: PASSWORD_HASH_PATTERN,
      description: '64-char lowercase hex digest',
    },
    role: { bsonType: 'string', enum: [...ROLES] },
    createdAt: { bsonType: 'date' },
  },
} as const;
