"""
Casos controlados de definiciones OpenAPI (YAML y JSON).

El enunciado pide analizar también las definiciones de API (`openapi.yml`,
`openapi.json`, `swagger.json`). En ellas no hay código ejecutable, pero sí se
declaran decisiones de seguridad que corresponden a varias categorías del OWASP
API Security Top 10:2023:

  * operaciones sin esquema de seguridad o con `security: []` (CWE-306, API2);
  * servidores publicados por `http://` (CWE-319, API8);
  * listas y cadenas sin límites (`maxItems`, `maxLength`, `maximum`) y
    paginación sin tope (CWE-770, API4);
  * operaciones administrativas sin scopes ni roles (CWE-285, API5);
  * esquemas de escritura que aceptan propiedades adicionales o exponen campos
    como `role` o `isAdmin` (CWE-915, API3).

La versión segura de cada plantilla conserva los mismos paths y cambia solo
la declaración de seguridad.
"""

_INFO = """info:
  title: @E@ API
  version: 1.0.0
"""


def registrar(plantilla):
    # -------------------------------------------- operación sin autenticación (CWE-306)
    plantilla("api-auth-yml-v1", "autenticacion", "CWE-306", 1, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """servers:
  - url: https://api.example.com@base@
paths:
  /@es@:
    get:
      summary: List @es@
      responses:
        '200':
          description: OK
  /@es@/{@id@}:
    delete:
      summary: Delete a @e@
      parameters:
        - name: @id@
          in: path
          required: true
          schema:
            type: integer
      responses:
        '204':
          description: Deleted
""")
    plantilla("api-auth-yml-s1", "autenticacion", "CWE-306", 0, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """servers:
  - url: https://api.example.com@base@
security:
  - bearerAuth: []
paths:
  /@es@:
    get:
      summary: List @es@
      responses:
        '200':
          description: OK
        '401':
          description: Unauthorized
  /@es@/{@id@}:
    delete:
      summary: Delete a @e@
      parameters:
        - name: @id@
          in: path
          required: true
          schema:
            type: integer
      responses:
        '204':
          description: Deleted
        '401':
          description: Unauthorized
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
""")
    plantilla("api-auth-yml-v2", "autenticacion", "CWE-306", 1, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """servers:
  - url: https://api.example.com@base@
security:
  - bearerAuth: []
paths:
  /@es@/{@id@}:
    get:
      summary: Get a @e@
      parameters:
        - name: @id@
          in: path
          required: true
          schema:
            type: integer
      responses:
        '200':
          description: OK
  /@es@/export:
    post:
      summary: Export every @e@ as CSV
      security: []
      responses:
        '200':
          description: CSV file
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
""")
    plantilla("api-auth-yml-s2", "autenticacion", "CWE-306", 0, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """servers:
  - url: https://api.example.com@base@
security:
  - bearerAuth: []
paths:
  /@es@/{@id@}:
    get:
      summary: Get a @e@
      parameters:
        - name: @id@
          in: path
          required: true
          schema:
            type: integer
      responses:
        '200':
          description: OK
  /@es@/export:
    post:
      summary: Export every @e@ as CSV
      security:
        - bearerAuth: []
      responses:
        '200':
          description: CSV file
        '403':
          description: Forbidden
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
""")
    plantilla("api-auth-json-v1", "autenticacion", "CWE-306", 1, "openapi", "openapi", """
{
  "openapi": "3.0.3",
  "info": { "title": "@E@ API", "version": "1.0.0" },
  "servers": [ { "url": "https://api.example.com@base@" } ],
  "paths": {
    "/@es@/{@id@}": {
      "put": {
        "summary": "Update a @e@",
        "parameters": [
          { "name": "@id@", "in": "path", "required": true, "schema": { "type": "integer" } }
        ],
        "responses": { "200": { "description": "Updated" } }
      }
    }
  }
}
""")
    plantilla("api-auth-json-s1", "autenticacion", "CWE-306", 0, "openapi", "openapi", """
{
  "openapi": "3.0.3",
  "info": { "title": "@E@ API", "version": "1.0.0" },
  "servers": [ { "url": "https://api.example.com@base@" } ],
  "security": [ { "bearerAuth": [] } ],
  "paths": {
    "/@es@/{@id@}": {
      "put": {
        "summary": "Update a @e@",
        "parameters": [
          { "name": "@id@", "in": "path", "required": true, "schema": { "type": "integer" } }
        ],
        "responses": { "200": { "description": "Updated" }, "401": { "description": "Unauthorized" } }
      }
    }
  },
  "components": {
    "securitySchemes": {
      "bearerAuth": { "type": "http", "scheme": "bearer", "bearerFormat": "JWT" }
    }
  }
}
""")

    # ------------------------------------------------- transporte sin TLS (CWE-319)
    plantilla("api-tls-yml-v1", "configuracion", "CWE-319", 1, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """servers:
  - url: http://api.example.com@base@
  - url: http://@svc@:@port@@base@
security:
  - bearerAuth: []
paths:
  /@es@:
    get:
      summary: List @es@
      responses:
        '200':
          description: OK
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
""")
    plantilla("api-tls-yml-s1", "configuracion", "CWE-319", 0, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """servers:
  - url: https://api.example.com@base@
  - url: https://staging.api.example.com@base@
security:
  - bearerAuth: []
paths:
  /@es@:
    get:
      summary: List @es@
      responses:
        '200':
          description: OK
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
""")
    plantilla("api-tls-json-v1", "configuracion", "CWE-319", 1, "openapi", "openapi", """
{
  "swagger": "2.0",
  "info": { "title": "@E@ API", "version": "1.0.0" },
  "host": "api.example.com",
  "basePath": "@base@",
  "schemes": [ "http" ],
  "securityDefinitions": {
    "apiKey": { "type": "apiKey", "name": "X-API-Key", "in": "header" }
  },
  "security": [ { "apiKey": [] } ],
  "paths": {
    "/@es@": {
      "get": { "summary": "List @es@", "responses": { "200": { "description": "OK" } } }
    }
  }
}
""")
    plantilla("api-tls-json-s1", "configuracion", "CWE-319", 0, "openapi", "openapi", """
{
  "swagger": "2.0",
  "info": { "title": "@E@ API", "version": "1.0.0" },
  "host": "api.example.com",
  "basePath": "@base@",
  "schemes": [ "https" ],
  "securityDefinitions": {
    "apiKey": { "type": "apiKey", "name": "X-API-Key", "in": "header" }
  },
  "security": [ { "apiKey": [] } ],
  "paths": {
    "/@es@": {
      "get": { "summary": "List @es@", "responses": { "200": { "description": "OK" } } }
    }
  }
}
""")

    # ----------------------------------------------- sin límites de recursos (CWE-770)
    plantilla("api-res-yml-v1", "consumo_recursos", "CWE-770", 1, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """servers:
  - url: https://api.example.com@base@
security:
  - bearerAuth: []
paths:
  /@es@:
    get:
      summary: List @es@
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
      responses:
        '200':
          description: OK
          content:
            application/json:
              schema:
                type: array
                items:
                  $ref: '#/components/schemas/@E@'
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    @E@:
      type: object
      properties:
        id:
          type: integer
        description:
          type: string
""")
    plantilla("api-res-yml-s1", "consumo_recursos", "CWE-770", 0, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """servers:
  - url: https://api.example.com@base@
security:
  - bearerAuth: []
paths:
  /@es@:
    get:
      summary: List @es@
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
            minimum: 1
            maximum: 100
            default: 20
      responses:
        '200':
          description: OK
          content:
            application/json:
              schema:
                type: array
                maxItems: 100
                items:
                  $ref: '#/components/schemas/@E@'
        '429':
          description: Too many requests
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    @E@:
      type: object
      properties:
        id:
          type: integer
        description:
          type: string
          maxLength: 500
""")
    plantilla("api-res-yml-v2", "consumo_recursos", "CWE-770", 1, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """security:
  - bearerAuth: []
paths:
  /@es@/bulk:
    post:
      summary: Create many @es@ at once
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: array
              items:
                type: object
                properties:
                  name:
                    type: string
                  notes:
                    type: string
      responses:
        '201':
          description: Created
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
""")
    plantilla("api-res-yml-s2", "consumo_recursos", "CWE-770", 0, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """security:
  - bearerAuth: []
paths:
  /@es@/bulk:
    post:
      summary: Create many @es@ at once
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: array
              maxItems: 50
              items:
                type: object
                properties:
                  name:
                    type: string
                    maxLength: 80
                  notes:
                    type: string
                    maxLength: 1000
      responses:
        '201':
          description: Created
        '413':
          description: Payload too large
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
""")
    plantilla("api-res-json-v1", "consumo_recursos", "CWE-770", 1, "openapi", "openapi", """
{
  "openapi": "3.0.3",
  "info": { "title": "@E@ API", "version": "1.0.0" },
  "security": [ { "bearerAuth": [] } ],
  "paths": {
    "/@es@/search": {
      "get": {
        "parameters": [
          { "name": "q", "in": "query", "schema": { "type": "string" } },
          { "name": "pageSize", "in": "query", "schema": { "type": "integer" } }
        ],
        "responses": { "200": { "description": "OK" } }
      }
    }
  },
  "components": {
    "securitySchemes": { "bearerAuth": { "type": "http", "scheme": "bearer" } }
  }
}
""")
    plantilla("api-res-json-s1", "consumo_recursos", "CWE-770", 0, "openapi", "openapi", """
{
  "openapi": "3.0.3",
  "info": { "title": "@E@ API", "version": "1.0.0" },
  "security": [ { "bearerAuth": [] } ],
  "paths": {
    "/@es@/search": {
      "get": {
        "parameters": [
          { "name": "q", "in": "query", "schema": { "type": "string", "maxLength": 100 } },
          { "name": "pageSize", "in": "query", "schema": { "type": "integer", "minimum": 1, "maximum": 50 } }
        ],
        "responses": { "200": { "description": "OK" }, "429": { "description": "Too many requests" } }
      }
    }
  },
  "components": {
    "securitySchemes": { "bearerAuth": { "type": "http", "scheme": "bearer" } }
  }
}
""")

    # ------------------------------------- operación administrativa sin scopes (CWE-285)
    plantilla("api-bfla-yml-v1", "bfla", "CWE-285", 1, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """servers:
  - url: https://api.example.com@base@
paths:
  /admin/users/{userId}/role:
    put:
      summary: Change a user role
      security:
        - oauth2: []
      parameters:
        - name: userId
          in: path
          required: true
          schema:
            type: integer
      responses:
        '200':
          description: Role updated
components:
  securitySchemes:
    oauth2:
      type: oauth2
      flows:
        clientCredentials:
          tokenUrl: https://auth.example.com/token
          scopes: {}
""")
    plantilla("api-bfla-yml-s1", "bfla", "CWE-285", 0, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """servers:
  - url: https://api.example.com@base@
paths:
  /admin/users/{userId}/role:
    put:
      summary: Change a user role
      security:
        - oauth2: [admin:users]
      parameters:
        - name: userId
          in: path
          required: true
          schema:
            type: integer
      responses:
        '200':
          description: Role updated
        '403':
          description: Forbidden
components:
  securitySchemes:
    oauth2:
      type: oauth2
      flows:
        clientCredentials:
          tokenUrl: https://auth.example.com/token
          scopes:
            admin:users: Manage user roles
            @es@:read: Read @es@
""")
    plantilla("api-bfla-json-v1", "bfla", "CWE-285", 1, "openapi", "openapi", """
{
  "openapi": "3.0.3",
  "info": { "title": "@E@ API", "version": "1.0.0" },
  "paths": {
    "/admin/@es@/{@id@}": {
      "delete": {
        "security": [ { "oauth2": [] } ],
        "parameters": [ { "name": "@id@", "in": "path", "required": true, "schema": { "type": "integer" } } ],
        "responses": { "204": { "description": "Deleted" } }
      }
    }
  },
  "components": {
    "securitySchemes": {
      "oauth2": {
        "type": "oauth2",
        "flows": { "clientCredentials": { "tokenUrl": "https://auth.example.com/token", "scopes": {} } }
      }
    }
  }
}
""")
    plantilla("api-bfla-json-s1", "bfla", "CWE-285", 0, "openapi", "openapi", """
{
  "openapi": "3.0.3",
  "info": { "title": "@E@ API", "version": "1.0.0" },
  "paths": {
    "/admin/@es@/{@id@}": {
      "delete": {
        "security": [ { "oauth2": [ "admin:@es@" ] } ],
        "parameters": [ { "name": "@id@", "in": "path", "required": true, "schema": { "type": "integer" } } ],
        "responses": { "204": { "description": "Deleted" }, "403": { "description": "Forbidden" } }
      }
    }
  },
  "components": {
    "securitySchemes": {
      "oauth2": {
        "type": "oauth2",
        "flows": {
          "clientCredentials": {
            "tokenUrl": "https://auth.example.com/token",
            "scopes": { "admin:@es@": "Delete @es@" }
          }
        }
      }
    }
  }
}
""")

    # ------------------------------------------ esquemas de escritura abiertos (CWE-915)
    plantilla("api-mass-yml-v1", "asignacion_masiva", "CWE-915", 1, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """security:
  - bearerAuth: []
paths:
  /users/me:
    patch:
      summary: Update the current user
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/User'
      responses:
        '200':
          description: OK
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    User:
      type: object
      additionalProperties: true
      properties:
        id:
          type: integer
        email:
          type: string
        role:
          type: string
        isAdmin:
          type: boolean
""")
    plantilla("api-mass-yml-s1", "asignacion_masiva", "CWE-915", 0, "openapi", "openapi", """
openapi: 3.0.3
""" + _INFO + """security:
  - bearerAuth: []
paths:
  /users/me:
    patch:
      summary: Update the current user
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/UserUpdate'
      responses:
        '200':
          description: OK
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    UserUpdate:
      type: object
      additionalProperties: false
      properties:
        email:
          type: string
          format: email
        displayName:
          type: string
          maxLength: 60
    User:
      type: object
      properties:
        id:
          type: integer
          readOnly: true
        role:
          type: string
          readOnly: true
""")
    plantilla("api-mass-json-v1", "asignacion_masiva", "CWE-915", 1, "openapi", "openapi", """
{
  "openapi": "3.0.3",
  "info": { "title": "@E@ API", "version": "1.0.0" },
  "security": [ { "bearerAuth": [] } ],
  "paths": {
    "/@es@/{@id@}": {
      "put": {
        "requestBody": {
          "content": { "application/json": { "schema": { "$ref": "#/components/schemas/@E@" } } }
        },
        "responses": { "200": { "description": "OK" } }
      }
    }
  },
  "components": {
    "securitySchemes": { "bearerAuth": { "type": "http", "scheme": "bearer" } },
    "schemas": {
      "@E@": {
        "type": "object",
        "properties": {
          "id": { "type": "integer" },
          "ownerId": { "type": "integer" },
          "status": { "type": "string" },
          "price": { "type": "number" }
        }
      }
    }
  }
}
""")
    plantilla("api-mass-json-s1", "asignacion_masiva", "CWE-915", 0, "openapi", "openapi", """
{
  "openapi": "3.0.3",
  "info": { "title": "@E@ API", "version": "1.0.0" },
  "security": [ { "bearerAuth": [] } ],
  "paths": {
    "/@es@/{@id@}": {
      "put": {
        "requestBody": {
          "content": { "application/json": { "schema": { "$ref": "#/components/schemas/@E@Update" } } }
        },
        "responses": { "200": { "description": "OK" } }
      }
    }
  },
  "components": {
    "securitySchemes": { "bearerAuth": { "type": "http", "scheme": "bearer" } },
    "schemas": {
      "@E@Update": {
        "type": "object",
        "additionalProperties": false,
        "properties": {
          "status": { "type": "string", "enum": [ "draft", "submitted" ] }
        }
      },
      "@E@": {
        "type": "object",
        "properties": {
          "id": { "type": "integer", "readOnly": true },
          "ownerId": { "type": "integer", "readOnly": true },
          "price": { "type": "number", "readOnly": true }
        }
      }
    }
  }
}
""")
