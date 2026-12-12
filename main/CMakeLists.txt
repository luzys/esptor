idf_component_register(SRCS "main.c"
                       INCLUDE_DIRS "."
                       REQUIRES spiffs esp_wifi nvs_flash esp_netif minitor wolfssl driver vfs
                       EMBED_TXTFILES "index.html")
