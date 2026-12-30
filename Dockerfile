# Dockerfile
# Stage 1: Build & Install Dependencies
FROM node:20-alpine AS builder
WORKDIR /usr/src/app
COPY package*.json ./
# Install only production dependencies
RUN npm ci --only=production

# Stage 2: Production Runtime (Minimal Image)
FROM node:20-alpine AS production
# Set Node environment to production
ENV NODE_ENV=production
# Run as a non-root user for security (Least Privilege)
USER node
WORKDIR /usr/src/app

# Copy dependencies and source code from the builder stage
COPY --from=builder --chown=node:node /usr/src/app/node_modules ./node_modules
COPY --chown=node:node src/ ./src/
COPY --chown=node:node public/ ./public/

EXPOSE 4000
CMD ["node", "src/server.js"]