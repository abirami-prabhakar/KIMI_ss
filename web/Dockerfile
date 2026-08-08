FROM node:22-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
ENV API_ORIGIN=http://api:8000
COPY nginx.conf /etc/nginx/conf.d.src/default.conf.tmpl
COPY --from=build /app/dist /usr/share/nginx/html
COPY docker-entrypoint.d/render-config.sh /docker-entrypoint.d/40-render-config.sh
RUN chmod +x /docker-entrypoint.d/40-render-config.sh \
    && chown nginx:nginx /etc/nginx/conf.d \
    && chmod 0755 /etc/nginx/conf.d
USER nginx
EXPOSE 8080
