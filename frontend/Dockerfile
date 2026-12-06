# --- Build stage (needs internet/npm registry access; run this on a
#     connected build machine, then ship the resulting image into the
#     offline network - see README.md "Offline / air-gapped deployment") ---
FROM node:20-alpine AS build
WORKDIR /app
COPY package.json ./
RUN npm install
COPY . .
RUN npm run build

# --- Runtime stage: static files + nginx only, no internet required ---
FROM nginx:1.27-alpine
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
