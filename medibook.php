<?php


error_reporting(E_ALL);
ini_set('display_errors', 1);
ini_set('display_startup_errors', 1);


session_start();

define('DB_SERVER', 'localhost');
define('DB_USERNAME', 'root');
define('DB_PASSWORD', '');
define('DB_NAME', 'medibook_db');

$mysqli = new mysqli(DB_SERVER, DB_USERNAME, DB_PASSWORD, DB_NAME);

if ($mysqli->connect_errno) {
    die("ERROR: No se pudo conectar a MySQL: " . $mysqli->connect_error);
}
$mysqli->set_charset("utf8");


function sanear($conn, $data) {
    return $conn->real_escape_string(htmlspecialchars(strip_tags(trim($data))));
}



$action = $_GET['action'] ?? 'login';
$id_usuario = $_SESSION['id_usuario'] ?? null;
$rol_usuario = $_SESSION['rol'] ?? null;
$nombre_usuario = $_SESSION['nombre_usuario'] ?? 'Invitado';

function redirect($action_name) {
    header("Location: medibook.php?action=$action_name");
    exit;
}

if ($action === 'logout') {
    $_SESSION = array();
    session_destroy();
    redirect('login');
}



function handle_login($mysqli) {
    $mensaje = '';
    if ($_SERVER["REQUEST_METHOD"] == "POST") {
        $email = sanear($mysqli, $_POST['email']);
        $contrasena = $_POST['contrasena'];
        
        $sql = "SELECT id, nombre, contrasena, rol FROM Usuarios WHERE email = ?";
        if ($stmt = $mysqli->prepare($sql)) {
            $stmt->bind_param("s", $email);
            $stmt->execute();
            $stmt->store_result();
            
            if ($stmt->num_rows == 1) {
                $id = null;
                $nombre = null;
                $hash_contrasena = null;
                $rol = null;
                $stmt->bind_result($id, $nombre, $hash_contrasena, $rol);
                $stmt->fetch();
                $stmt->close();
                
                if ($hash_contrasena !== null && password_verify($contrasena, $hash_contrasena)) {
                    //  Regenerar session ID
                    session_regenerate_id(true);
                    
                    // Actualizar hash si es necesario
                    if ($hash_contrasena !== null && password_needs_rehash($hash_contrasena, PASSWORD_DEFAULT)) {
                        $new_hash = password_hash($contrasena, PASSWORD_DEFAULT);
                        $sql_update = "UPDATE Usuarios SET contrasena = ? WHERE id = ?";
                        if ($stmt_update = $mysqli->prepare($sql_update)) {
                            $stmt_update->bind_param("si", $new_hash, $id);
                            $stmt_update->execute();
                            $stmt_update->close();
                        }
                    }
                    
                    $_SESSION['loggedin'] = true;
                    $_SESSION['id_usuario'] = $id;
                    $_SESSION['nombre_usuario'] = $nombre;
                    $_SESSION['rol'] = $rol;
                    
                    if ($rol === 'admin' || $rol === 'medico') {
                        redirect('admin_dashboard');
                    } else {
                        redirect('paciente_dashboard');
                    }
                } else {
                    $mensaje = "La contraseña no es válida.";
                }
            } else {
                $mensaje = "No se encontró una cuenta con ese email.";
            }
        } else {
            $mensaje = "Error de preparación SQL: " . $mysqli->error;
        }
    }
    render_login($mensaje);
}

function handle_registro($mysqli) {
    $mensaje = '';
    if ($_SERVER["REQUEST_METHOD"] == "POST") {
        $nombre = sanear($mysqli, $_POST['nombre']);
        $email = sanear($mysqli, $_POST['email']);
        $contrasena = $_POST['contrasena'];
        
        if (empty($nombre) || empty($email) || empty($contrasena)) {
            $mensaje = "Todos los campos son obligatorios.";
        } else {
            $contrasena_hashed = password_hash($contrasena, PASSWORD_DEFAULT);
            $sql = "INSERT INTO Usuarios (nombre, email, contrasena, rol) VALUES (?, ?, ?, 'paciente')";
            
            if ($stmt = $mysqli->prepare($sql)) {
                $stmt->bind_param("sss", $nombre, $email, $contrasena_hashed);
                if ($stmt->execute()) {
                    redirect('login');
                } else {
                    $mensaje = ($mysqli->errno == 1062) ? "El email ya está registrado." : "Error al registrar: " . $stmt->error;
                }
                $stmt->close();
            } else {
                $mensaje = "Error de preparación SQL: " . $mysqli->error;
            }
        }
    }
    render_registro($mensaje);
}


function handle_paciente_dashboard($mysqli, $id_usuario) {
    if (!isset($_SESSION['loggedin']) || $_SESSION['rol'] !== 'paciente') redirect('login');
    
    $sql = "SELECT c.fecha_hora, u_medico.nombre as medico_nombre, e.nombre as especialidad
            FROM Citas c
            JOIN Medicos m ON c.id_medico = m.id
            JOIN Usuarios u_medico ON m.id_usuario = u_medico.id
            JOIN Especialidades e ON m.id_especialidad = e.id
            WHERE c.id_paciente = ? AND c.fecha_hora >= NOW()
            ORDER BY c.fecha_hora ASC LIMIT 5";
    $citas = [];
    
    if ($stmt = $mysqli->prepare($sql)) {
        $stmt->bind_param("i", $id_usuario);
        if ($stmt->execute()) {
            $resultado = $stmt->get_result();
            if ($resultado) {
                while ($fila = $resultado->fetch_assoc()) {
            $citas[] = $fila;
                }
            }
        }
        $stmt->close();
    }
    render_paciente_dashboard($citas);
}

function handle_reservar_cita($mysqli, $id_usuario) {
    if (!isset($_SESSION['loggedin']) || $_SESSION['rol'] !== 'paciente') redirect('login');
    $mensaje = '';

    if ($_SERVER["REQUEST_METHOD"] == "POST" && isset($_POST['accion']) && $_POST['accion'] == 'reservar') {
        if (empty($_POST['id_medico']) || empty($_POST['fecha_hora']) || empty($_POST['motivo'])) {
            $mensaje = "<p class='alert alert-danger'>Todos los campos son requeridos.</p>";
        } else {
            $id_medico = (int)$_POST['id_medico'];
            $fecha_hora = sanear($mysqli, $_POST['fecha_hora']);
            $motivo = sanear($mysqli, $_POST['motivo']);

            //  Validar fecha futura
            $timestamp = strtotime($fecha_hora);
            if ($timestamp === false || $timestamp <= time()) {
                $mensaje = "<p class='alert alert-danger'>La fecha debe ser futura.</p>";
            } else {
                //  Verificar que el médico existe
                $sql_medico = "SELECT id FROM Medicos WHERE id = ?";
                $medico_existe = false;
                
                if ($stmt_medico = $mysqli->prepare($sql_medico)) {
                    $stmt_medico->bind_param("i", $id_medico);
                    $stmt_medico->execute();
                    $stmt_medico->store_result();
                    $medico_existe = ($stmt_medico->num_rows > 0);
                    $stmt_medico->close();
                }
                
                if (!$medico_existe) {
                    $mensaje = "<p class='alert alert-danger'>Médico no válido.</p>";
                } else {
                    //  Verificar disponibilidad
                    $sql_disponibilidad = "SELECT COUNT(*) as total FROM Citas
                    WHERE id_medico = ? AND fecha_hora = ?
                    AND estado IN ('pendiente', 'confirmada')";
                    
                    $total = 0;
                    if ($stmt_disp = $mysqli->prepare($sql_disponibilidad)) {
                        $stmt_disp->bind_param("is", $id_medico, $fecha_hora);
                        $stmt_disp->execute();
                        $stmt_disp->bind_result($total);
                        $stmt_disp->fetch();
                        $stmt_disp->close();
                        
                        if ($total > 0) {
                            $mensaje = "<p class='alert alert-warning'>Este horario ya está ocupado.</p>";
                        } else {
                            $sql_reserva = "INSERT INTO Citas (id_paciente, id_medico, fecha_hora, motivo, estado) 
                            VALUES (?, ?, ?, ?, 'pendiente')";
                            
                            if ($stmt_reserva = $mysqli->prepare($sql_reserva)) {
                                $stmt_reserva->bind_param("iiss", $id_usuario, $id_medico, $fecha_hora, $motivo);
                                if ($stmt_reserva->execute()) {
                                    $mensaje = "<p class='alert alert-success'> Cita reservada con éxito.</p>";
                                } else {
                                    $mensaje = "<p class='alert alert-danger'>Error: " . htmlspecialchars($stmt_reserva->error) . "</p>";
                                }
                                $stmt_reserva->close();
                            }
                        }
                    }
                }
            }
        }
    }

    $especialidades_res = $mysqli->query("SELECT id, nombre FROM Especialidades ORDER BY nombre");
    $medicos_res = $mysqli->query("SELECT m.id, u.nombre, e.nombre AS especialidad
                                    FROM Medicos m
                                    JOIN Usuarios u ON m.id_usuario = u.id
                                    JOIN Especialidades e ON m.id_especialidad = e.id
                                    ORDER BY u.nombre");
    
    $especialidades = $especialidades_res ? $especialidades_res->fetch_all(MYSQLI_ASSOC) : [];
    $medicos = $medicos_res ? $medicos_res->fetch_all(MYSQLI_ASSOC) : [];
    
    render_reservar_cita($mensaje, $especialidades, $medicos);
}

// ---------------------------------------------------------------------------------
// 5. ADMIN/MÉDICO - VERSIÓN CORREGIDA
// ---------------------------------------------------------------------------------

function handle_admin_dashboard($mysqli, $id_usuario, $rol_usuario) {
    if (!isset($_SESSION['loggedin']) || ($rol_usuario !== 'admin' && $rol_usuario !== 'medico')) redirect('login');

    $es_admin = $rol_usuario === 'admin';
    
    // Usar prepared statement para médicos
    if ($es_admin) {
        $sql_citas = "SELECT c.id, c.fecha_hora, c.estado,
    p.nombre AS paciente_nombre, u_medico.nombre AS medico_nombre
            FROM Citas c
                    JOIN Usuarios p ON c.id_paciente = p.id
                    JOIN Medicos m ON c.id_medico = m.id
                    JOIN Usuarios u_medico ON m.id_usuario = u_medico.id
                    WHERE c.fecha_hora >= NOW()
                    ORDER BY c.fecha_hora ASC";
        
        $resultado_citas = $mysqli->query($sql_citas);
    } else {
        $sql_citas = "SELECT c.id, c.fecha_hora, c.estado,
    p.nombre AS paciente_nombre, u_medico.nombre AS medico_nombre
                FROM Citas c
                    JOIN Usuarios p ON c.id_paciente = p.id
                    JOIN Medicos m ON c.id_medico = m.id
                    JOIN Usuarios u_medico ON m.id_usuario = u_medico.id
                    WHERE c.fecha_hora >= NOW() AND m.id_usuario = ?
                    ORDER BY c.fecha_hora ASC";
        
        if ($stmt = $mysqli->prepare($sql_citas)) {
            $stmt->bind_param("i", $id_usuario);
            $stmt->execute();
            $resultado_citas = $stmt->get_result();
            $stmt->close();
        } else {
            $resultado_citas = null;
        }
    }

    render_admin_dashboard($es_admin, $rol_usuario, $resultado_citas);
}

function handle_ver_cita($mysqli, $id_usuario, $rol_usuario) {
    if (!isset($_SESSION['loggedin']) || ($rol_usuario !== 'admin' && $rol_usuario !== 'medico')) redirect('login');
    
    $id_cita = isset($_GET['id']) ? (int)$_GET['id'] : 0;
    if ($id_cita === 0) redirect('admin_dashboard');

    // Verificar permisos para médicos
    if ($rol_usuario === 'medico') {
        $sql_permiso = "SELECT COUNT(*) as tiene_permiso FROM Citas c
                    JOIN Medicos m ON c.id_medico = m.id
                    WHERE c.id = ? AND m.id_usuario = ?";
        
        $tiene_permiso = 0;
        if ($stmt_permiso = $mysqli->prepare($sql_permiso)) {
            $stmt_permiso->bind_param("ii", $id_cita, $id_usuario);
            $stmt_permiso->execute();
            $stmt_permiso->bind_result($tiene_permiso);
            $stmt_permiso->fetch();
            $stmt_permiso->close();
            
            if ($tiene_permiso == 0) {
                die(" No tienes permiso para acceder a esta cita.");
            }
        }
    }

    $mensaje = '';

    if ($_SERVER["REQUEST_METHOD"] == "POST") {
        $nuevo_estado = sanear($mysqli, $_POST['estado'] ?? '');
        $observaciones = sanear($mysqli, $_POST['observaciones'] ?? '');
        $diagnostico = sanear($mysqli, $_POST['diagnostico'] ?? '');

        //  Usar transacción
        $mysqli->begin_transaction();
        
        try {
            $sql_update = "UPDATE Citas SET estado = ? WHERE id = ?";
            if ($stmt_update = $mysqli->prepare($sql_update)) {
                $stmt_update->bind_param("si", $nuevo_estado, $id_cita);
                $stmt_update->execute();
                $stmt_update->close();
            } else {
                throw new Exception("Error al actualizar cita");
            }
            
            $sql_check = "SELECT id_cita FROM Registros_Medicos WHERE id_cita = ?";
            $existe_registro = false;
            
            if ($stmt_check = $mysqli->prepare($sql_check)) {
                $stmt_check->bind_param("i", $id_cita);
                $stmt_check->execute();
                $stmt_check->store_result();
                $existe_registro = ($stmt_check->num_rows > 0);
                $stmt_check->close();
            }
            
            if ($existe_registro) {
                $sql_registro = "UPDATE Registros_Medicos
                                SET observaciones = ?, diagnostico = ?
                                WHERE id_cita = ?";
                if ($stmt_reg = $mysqli->prepare($sql_registro)) {
                    $stmt_reg->bind_param("ssi", $observaciones, $diagnostico, $id_cita);
                    $stmt_reg->execute();
                    $stmt_reg->close();
                }
            } else {
                $sql_registro = "INSERT INTO Registros_Medicos (id_cita, observaciones, diagnostico)
                                VALUES (?, ?, ?)";
                if ($stmt_reg = $mysqli->prepare($sql_registro)) {
                    $stmt_reg->bind_param("iss", $id_cita, $observaciones, $diagnostico);
                    $stmt_reg->execute();
                    $stmt_reg->close();
                }
            }
            
            $mysqli->commit();
            $mensaje = "<p class='alert alert-success'>Datos actualizados con éxito.</p>";
            
        } catch (Exception $e) {
            $mysqli->rollback();
            $mensaje = "<p class='alert alert-danger'> Error: " . htmlspecialchars($e->getMessage()) . "</p>";
        }
    }

    $sql_detalle = "SELECT c.*, p.nombre AS paciente_nombre, u_medico.nombre AS medico_nombre,
                    e.nombre AS especialidad_nombre, rm.observaciones, rm.diagnostico
                    FROM Citas c
                    JOIN Usuarios p ON c.id_paciente = p.id
                    JOIN Medicos m ON c.id_medico = m.id
                    JOIN Usuarios u_medico ON m.id_usuario = u_medico.id
                    JOIN Especialidades e ON m.id_especialidad = e.id
                    LEFT JOIN Registros_Medicos rm ON c.id = rm.id_cita
                    WHERE c.id = ?";

    $cita = null;
    if ($stmt_detalle = $mysqli->prepare($sql_detalle)) {
        $stmt_detalle->bind_param("i", $id_cita);
        $stmt_detalle->execute();
        $resultado = $stmt_detalle->get_result();
        if ($resultado && $resultado->num_rows > 0) {
            $cita = $resultado->fetch_assoc();
        }
        $stmt_detalle->close();
    }

    if (!$cita) {
        die(" Cita no encontrada.");
    }
    
    render_ver_cita($mensaje, $cita);
}

// ---------------------------------------------------------------------------------
// 6. VISTAS HTML
// ---------------------------------------------------------------------------------

function render_header($title) {
    echo "<!DOCTYPE html>
    <html lang='es'>
    <head>
        <title>$title</title>
        <meta charset='UTF-8'>
        <meta name='viewport' content='width=device-width, initial-scale=1'>
        <link href='https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css' rel='stylesheet'>
        <style>
            .login-container { max-width: 400px; margin-top: 50px; }
            .dashboard-nav a { margin-right: 15px; }
        </style>
    </head>
    <body>
        <div class='container'>";
}

function render_footer() {
    echo "</div>
        <script src='https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js'></script>
    </body>
    </html>";
}

function render_login($mensaje) {
    render_header("Login MediBook");
    echo "<div class='row justify-content-center'>
            <div class='col-md-6 login-container'>
                <div class='card shadow'>
                    <div class='card-body'>
                        <h2 class='card-title text-center mb-4'> MediBook</h2>";
    
    if ($mensaje) {
        echo "<div class='alert alert-danger'>" . htmlspecialchars($mensaje) . "</div>";
    }
    
    echo "          <form method='post' action='medibook.php?action=login'>
                        <div class='mb-3'>
                            <label for='email' class='form-label'>Email:</label>
                            <input type='email' class='form-control' id='email' name='email' required>
                        </div>
                        <div class='mb-3'>
                            <label for='password' class='form-label'>Contraseña:</label>
                            <input type='password' class='form-control' id='password' name='contrasena' required>
                        </div>
                        <button type='submit' class='btn btn-primary w-100'>Iniciar Sesión</button>
                    </form>
                    <p class='mt-3 text-center'>
                        ¿No tienes cuenta? <a href='medibook.php?action=registro'>Regístrate</a>
                    </p>
                    </div>
                </div>
            </div>
        </div>";
    render_footer();
}

function render_registro($mensaje) {
    render_header("Registro");
    echo "<div class='row justify-content-center'>
            <div class='col-md-6 login-container'>
                <div class='card shadow'>
                    <div class='card-body'>
                        <h2 class='card-title text-center mb-4'>Registro de Pacientes</h2>";
    
    if ($mensaje) {
        echo "<div class='alert alert-danger'>" . htmlspecialchars($mensaje) . "</div>";
    }
    
    echo "          <form method='post' action='medibook.php?action=registro'>
                        <div class='mb-3'>
                            <label for='nombre' class='form-label'>Nombre:</label>
                            <input type='text' class='form-control' id='nombre' name='nombre' required>
                        </div>
                        <div class='mb-3'>
                            <label for='email' class='form-label'>Email:</label>
                            <input type='email' class='form-control' id='email' name='email' required>
                        </div>
                        <div class='mb-3'>
                            <label for='password' class='form-label'>Contraseña:</label>
                            <input type='password' class='form-control' id='password' name='contrasena' required>
                        </div>
                        <button type='submit' class='btn btn-success w-100'>Registrarse</button>
                    </form>
                    <p class='mt-3 text-center'>
                        <a href='medibook.php?action=login'>Volver al Login</a>
                    </p>
                    </div>
                </div>
            </div>
        </div>";
    render_footer();
}

function render_paciente_dashboard($citas) {
    render_header("Dashboard Paciente");
    $nombre = htmlspecialchars($_SESSION['nombre_usuario'] ?? 'Paciente');
    
    echo "<h2 class='my-4'>Bienvenido, {$nombre} <span class='badge bg-primary'>Paciente</span></h2>";
    echo "<div class='dashboard-nav mb-4'>
        <a href='medibook.php?action=reservar_cita' class='btn btn-success me-2'>Reservar Cita</a>
        <a href='medibook.php?action=logout' class='btn btn-danger'> Cerrar Sesión</a>
    </div>";
    
    echo "<h3>Próximas Citas</h3>";
    if (count($citas) > 0) {
        echo "<table class='table table-striped'><thead><tr><th>Fecha/Hora</th><th>Médico</th><th>Especialidad</th></tr></thead><tbody>";
        foreach ($citas as $cita) {
            echo "<tr>
                <td>{$cita['fecha_hora']}</td>
                <td>" . htmlspecialchars($cita['medico_nombre']) . "</td>
                <td>" . htmlspecialchars($cita['especialidad']) . "</td>
            </tr>";
        }
        echo "</tbody></table>";
    } else {
        echo "<div class='alert alert-info'>No tienes citas próximas.</div>";
    }
    render_footer();
}

function render_reservar_cita($mensaje, $especialidades, $medicos) {
    render_header("Reservar Cita");
    echo "<h2 class='my-4'>Reservar Nueva Cita</h2>";
    echo "<p><a href='medibook.php?action=paciente_dashboard' class='btn btn-sm btn-secondary'>← Volver</a></p>";
    echo $mensaje;
    
    echo "<div class='card p-4'>
        <form method='post' action='medibook.php?action=reservar_cita'>
            <input type='hidden' name='accion' value='reservar'>

            <div class='mb-3'>
                <label for='id_medico' class='form-label'>Médico:</label>
                <select id='id_medico' name='id_medico' class='form-select' required>
                    <option value=''>Seleccione un médico...</option>";
    
    foreach($medicos as $med) {
        echo "<option value='{$med['id']}'>" . htmlspecialchars($med['nombre']) . " (" . htmlspecialchars($med['especialidad']) . ")</option>";
    }
    
    echo "          </select>
            </div>
            
            <div class='mb-3'>
                <label for='fecha_hora' class='form-label'>Fecha y Hora:</label>
                <input type='datetime-local' class='form-control' id='fecha_hora' name='fecha_hora' required>
            </div>
            
            <div class='mb-3'>
                <label for='motivo' class='form-label'>Motivo:</label>
                <textarea id='motivo' name='motivo' rows='3' class='form-control' required></textarea>
            </div>
            
            <button type='submit' class='btn btn-primary'>Confirmar Reserva</button>
        </form>
    </div>";
    render_footer();
}

function render_admin_dashboard($es_admin, $rol_usuario, $resultado_citas) {
    render_header("Dashboard " . strtoupper($rol_usuario));
    $nombre = htmlspecialchars($_SESSION['nombre_usuario'] ?? 'Usuario');
    $rol_badge = $es_admin ? 'bg-danger' : 'bg-warning text-dark';
    
    echo "<h2 class='my-4'>{$nombre} <span class='badge {$rol_badge}'>" . strtoupper($rol_usuario) . "</span></h2>";
    echo "<p><a href='medibook.php?action=logout' class='btn btn-danger'> Cerrar Sesión</a></p>";
    
    echo "<h3>Citas Próximas</h3>";
    if ($resultado_citas && $resultado_citas->num_rows > 0) {
        echo "<table class='table table-striped'>
                <thead><tr><th>Fecha/Hora</th><th>Paciente</th><th>Médico</th><th>Estado</th><th>Acciones</th></tr></thead>
                <tbody>";
        
        while($cita = $resultado_citas->fetch_assoc()) {
            $color = ($cita['estado'] == 'pendiente') ? 'warning' : (($cita['estado'] == 'confirmada') ? 'success' : 'secondary');
            echo "<tr>
                <td>{$cita['fecha_hora']}</td>
                <td>" . htmlspecialchars($cita['paciente_nombre']) . "</td>
                <td>" . htmlspecialchars($cita['medico_nombre']) . "</td>
                <td><span class='badge bg-{$color}'>" . strtoupper($cita['estado']) . "</span></td>
                <td><a href='medibook.php?action=ver_cita&id={$cita['id']}' class='btn btn-sm btn-primary'>Ver</a></td>
            </tr>";
        }
        echo "</tbody></table>";
    } else {
        echo "<div class='alert alert-info'>No hay citas próximas.</div>";
    }
    render_footer();
}

function render_ver_cita($mensaje, $cita) {
    render_header("Cita #" . $cita['id']);
    echo "<h2 class='my-4'>Detalle Cita #{$cita['id']}</h2>";
    echo "<p><a href='medibook.php?action=admin_dashboard' class='btn btn-sm btn-secondary mb-3'>← Volver</a></p>";
    echo $mensaje;

    echo "<div class='card mb-4'>
            <div class='card-header'>Información</div>
            <ul class='list-group list-group-flush'>
                <li class='list-group-item'><strong>Paciente:</strong> " . htmlspecialchars($cita['paciente_nombre']) . "</li>
                <li class='list-group-item'><strong>Médico:</strong> " . htmlspecialchars($cita['medico_nombre']) . " (" . htmlspecialchars($cita['especialidad_nombre']) . ")</li>
                <li class='list-group-item'><strong>Fecha:</strong> {$cita['fecha_hora']}</li>
                <li class='list-group-item'><strong>Motivo:</strong> " . htmlspecialchars($cita['motivo']) . "</li>
                <li class='list-group-item'><strong>Estado:</strong> <span class='badge bg-primary'>" . strtoupper($cita['estado']) . "</span></li>
            </ul>
        </div>";

    echo "<h3>Gestión</h3>
        <div class='card p-4'>
            <form method='post' action='medibook.php?action=ver_cita&id={$cita['id']}'>
                <div class='mb-3'>
                    <label for='estado' class='form-label'>Estado:</label>
                    <select id='estado' name='estado' class='form-select' required>
                        <option value='pendiente'" . ($cita['estado'] == 'pendiente' ? ' selected' : '') . ">Pendiente</option>
                        <option value='confirmada'" . ($cita['estado'] == 'confirmada' ? ' selected' : '') . ">Confirmada</option>
                        <option value='completada'" . ($cita['estado'] == 'completada' ? ' selected' : '') . ">Completada</option>
                        <option value='cancelada'" . ($cita['estado'] == 'cancelada' ? ' selected' : '') . ">Cancelada</option>
                    </select>
                </div>

                <div class='mb-3'>
                    <label for='observaciones' class='form-label'>Observaciones:</label>
                    <textarea id='observaciones' name='observaciones' rows='5' class='form-control'>" . htmlspecialchars($cita['observaciones'] ?? '') . "</textarea>
                </div>

                <div class='mb-3'>
                    <label for='diagnostico' class='form-label'>Diagnóstico:</label>
                    <textarea id='diagnostico' name='diagnostico' rows='5' class='form-control'>" . htmlspecialchars($cita['diagnostico'] ?? '') . "</textarea>
                </div>
                
                <button type='submit' class='btn btn-success'>Guardar Cambios</button>
            </form>
        </div>";
    render_footer();
}



if (isset($_SESSION['loggedin']) && ($action === 'login' || $action === 'registro' || $action === '')) {
    if ($_SESSION['rol'] === 'paciente') {
        redirect('paciente_dashboard');
    } else {
        redirect('admin_dashboard');
    }
}

switch ($action) {
    case 'registro':
        handle_registro($mysqli);
        break;
    case 'paciente_dashboard':
        handle_paciente_dashboard($mysqli, $id_usuario);
        break;
    case 'reservar_cita':
        handle_reservar_cita($mysqli, $id_usuario);
        break;
    case 'admin_dashboard':
        handle_admin_dashboard($mysqli, $id_usuario, $rol_usuario);
        break;
    case 'ver_cita':
        handle_ver_cita($mysqli, $id_usuario, $rol_usuario);
        break;
    case 'login':
    default:
        handle_login($mysqli);
        break;
}

$mysqli->close();
?>